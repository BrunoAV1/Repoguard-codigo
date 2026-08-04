import { createHash } from "node:crypto";
import path from "node:path";
import type { Achado, ArquivoAnalisado, Categoria, Confianca, Relatorio, Severidade } from "./types";
import type { RepositorioGitHub } from "./github";

interface Regra {
  id: string; titulo: string; categoria: Categoria; severidade: Severidade; confianca: Confianca;
  arquivos?: RegExp; padrao: RegExp; impacto: string; recomendacao: string; referencia: string;
}

const regras: Regra[] = [
  { id: "secret-private-key", titulo: "Chave privada possivelmente exposta", categoria: "segredos", severidade: "critica", confianca: "alta", padrao: /-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----/, impacto: "Uma chave privada pode permitir acesso não autorizado a sistemas e dados.", recomendacao: "Revogue a chave, remova-a do histórico Git e use um gerenciador de segredos.", referencia: "https://docs.github.com/pt/code-security/secret-scanning/introduction/about-secret-scanning" },
  { id: "secret-aws", titulo: "Chave de acesso AWS possivelmente exposta", categoria: "segredos", severidade: "critica", confianca: "alta", padrao: /\b(?:AKIA|ASIA)[A-Z0-9]{16}\b/, impacto: "Credenciais de nuvem expostas podem permitir uso indevido da conta.", recomendacao: "Desative a credencial imediatamente e substitua-a por identidade temporária.", referencia: "https://docs.aws.amazon.com/IAM/latest/UserGuide/best-practices.html" },
  { id: "secret-github", titulo: "Token do GitHub possivelmente exposto", categoria: "segredos", severidade: "critica", confianca: "alta", padrao: /\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36,255}\b/, impacto: "O token pode conceder acesso a repositórios e recursos da conta.", recomendacao: "Revogue o token, limpe o histórico e use secrets do ambiente.", referencia: "https://docs.github.com/pt/authentication/keeping-your-account-and-data-secure/removing-sensitive-data-from-a-repository" },
  { id: "secret-generic", titulo: "Segredo atribuído diretamente no código", categoria: "segredos", severidade: "alta", confianca: "media", padrao: /\b(?:api[_-]?key|secret|token|password|passwd)\b\s*[:=]\s*["'][A-Za-z0-9_./+=-]{12,200}["']/i, impacto: "Segredos no código podem ser recuperados no histórico e utilizados por terceiros.", recomendacao: "Rotacione o valor e carregue-o por variável de ambiente ou cofre de segredos.", referencia: "https://owasp.org/www-project-top-ten/" },
  { id: "actions-unpinned", titulo: "Action de terceiro sem fixação por commit", categoria: "actions", severidade: "media", confianca: "alta", arquivos: /^\.github\/workflows\/.+\.ya?ml$/i, padrao: /\buses:\s*[^\s@]+@(?![a-f0-9]{40}\b)[^\s#]+/i, impacto: "Uma tag mutável pode ser alterada e introduzir código comprometido no pipeline.", recomendacao: "Fixe a Action pelo SHA completo do commit e documente a versão.", referencia: "https://docs.github.com/pt/actions/security-guides/security-hardening-for-github-actions" },
  { id: "actions-pull-request-target", titulo: "Uso sensível de pull_request_target", categoria: "actions", severidade: "alta", confianca: "media", arquivos: /^\.github\/workflows\/.+\.ya?ml$/i, padrao: /\bpull_request_target\s*:/, impacto: "Esse gatilho pode expor permissões e segredos a código de contribuições não confiáveis.", recomendacao: "Separe operações privilegiadas e nunca execute o código do pull request nesse contexto.", referencia: "https://securitylab.github.com/resources/github-actions-preventing-pwn-requests/" },
  { id: "actions-write-all", titulo: "Permissões amplas no workflow", categoria: "actions", severidade: "alta", confianca: "alta", arquivos: /^\.github\/workflows\/.+\.ya?ml$/i, padrao: /\bpermissions:\s*write-all\b/i, impacto: "Um workflow comprometido pode modificar vários recursos do repositório.", recomendacao: "Defina permissões mínimas, preferencialmente read-all e concessões por job.", referencia: "https://docs.github.com/pt/actions/using-jobs/assigning-permissions-to-jobs" },
  { id: "docker-root", titulo: "Contêiner sem usuário não privilegiado", categoria: "infraestrutura", severidade: "media", confianca: "media", arquivos: /(?:^|\/)dockerfile$/i, padrao: /^\s*USER\s+(?:root|0)\s*$/i, impacto: "Processos como root ampliam o impacto de uma fuga do contêiner.", recomendacao: "Crie e utilize um usuário dedicado sem privilégios.", referencia: "https://docs.docker.com/build/building/best-practices/" },
  { id: "docker-latest", titulo: "Imagem Docker com tag latest", categoria: "supply-chain", severidade: "media", confianca: "alta", arquivos: /(?:^|\/)dockerfile$/i, padrao: /^\s*FROM\s+\S+:latest(?:\s|$)/i, impacto: "Tags mutáveis tornam builds não reproduzíveis e podem introduzir mudanças inesperadas.", recomendacao: "Fixe uma versão imutável e, quando possível, o digest da imagem.", referencia: "https://docs.docker.com/build/building/best-practices/" },
  { id: "k8s-privileged", titulo: "Contêiner Kubernetes privilegiado", categoria: "infraestrutura", severidade: "critica", confianca: "alta", arquivos: /\.ya?ml$/i, padrao: /\bprivileged:\s*true\b/i, impacto: "O contêiner pode obter amplo acesso ao nó hospedeiro.", recomendacao: "Remova o modo privilegiado e aplique securityContext restritivo.", referencia: "https://kubernetes.io/docs/concepts/security/pod-security-standards/" },
  { id: "k8s-root", titulo: "Execução como root permitida no Kubernetes", categoria: "infraestrutura", severidade: "alta", confianca: "alta", arquivos: /\.ya?ml$/i, padrao: /\brunAsNonRoot:\s*false\b/i, impacto: "A execução como root amplia o impacto de uma vulnerabilidade no contêiner.", recomendacao: "Defina runAsNonRoot como true e configure um UID não privilegiado.", referencia: "https://kubernetes.io/docs/tasks/configure-pod-container/security-context/" },
  { id: "terraform-open-ingress", titulo: "Regra de rede aberta para toda a internet", categoria: "infraestrutura", severidade: "alta", confianca: "media", arquivos: /\.tf$/i, padrao: /\b0\.0\.0\.0\/0\b/, impacto: "Serviços podem ficar acessíveis publicamente sem necessidade.", recomendacao: "Restrinja o CIDR às origens estritamente necessárias.", referencia: "https://developer.hashicorp.com/terraform/tutorials/configuration-language/sensitive-variables" },
  { id: "js-eval", titulo: "Execução dinâmica com eval", categoria: "aplicacao", severidade: "alta", confianca: "alta", arquivos: /\.(?:[cm]?js|jsx|ts|tsx)$/i, padrao: /\beval\s*\(/, impacto: "Entrada não confiável pode se transformar em execução de código.", recomendacao: "Substitua eval por parsing e operações explicitamente permitidas.", referencia: "https://owasp.org/www-community/attacks/Code_Injection" },
  { id: "js-child-process", titulo: "Execução de processo do sistema", categoria: "aplicacao", severidade: "alta", confianca: "media", arquivos: /\.(?:[cm]?js|jsx|ts|tsx)$/i, padrao: /(?:node:)?child_process|\bexecSync\s*\(|\bspawnSync\s*\(/, impacto: "Dados não confiáveis podem alcançar comandos do sistema operacional.", recomendacao: "Evite processos externos ou aplique uma lista fechada de comandos e argumentos.", referencia: "https://owasp.org/www-community/attacks/Command_Injection" },
  { id: "js-dangerous-html", titulo: "Renderização direta de HTML", categoria: "aplicacao", severidade: "alta", confianca: "media", arquivos: /\.(?:jsx|tsx)$/i, padrao: /\bdangerouslySetInnerHTML\b/, impacto: "Conteúdo não sanitizado pode permitir XSS.", recomendacao: "Renderize texto normalmente ou sanitize com biblioteca mantida e política restritiva.", referencia: "https://owasp.org/www-community/attacks/xss/" },
  { id: "python-shell", titulo: "Subprocesso Python com shell habilitado", categoria: "aplicacao", severidade: "alta", confianca: "alta", arquivos: /\.py$/i, padrao: /\bsubprocess\.[a-zA-Z_]+\s*\([^\n]{0,300}\bshell\s*=\s*True/, impacto: "Entrada não confiável pode causar injeção de comandos.", recomendacao: "Use shell=False e passe argumentos como lista validada.", referencia: "https://docs.python.org/3/library/subprocess.html#security-considerations" },
  { id: "python-deserialization", titulo: "Desserialização insegura em Python", categoria: "aplicacao", severidade: "alta", confianca: "media", arquivos: /\.py$/i, padrao: /\b(?:pickle\.loads?|yaml\.load)\s*\(/, impacto: "Dados manipulados podem executar código durante a desserialização.", recomendacao: "Use formatos seguros; para YAML, utilize safe_load.", referencia: "https://owasp.org/www-community/vulnerabilities/Deserialization_of_untrusted_data" },
  { id: "java-exec", titulo: "Execução de comando em Java/Kotlin", categoria: "aplicacao", severidade: "alta", confianca: "media", arquivos: /\.(?:java|kt|kts)$/i, padrao: /Runtime\.getRuntime\(\)\.exec\s*\(|ProcessBuilder\s*\(/, impacto: "Argumentos manipulados podem resultar em execução indevida de comandos.", recomendacao: "Evite comandos externos e valide os argumentos com lista permitida.", referencia: "https://owasp.org/www-community/attacks/Command_Injection" },
  { id: "php-eval", titulo: "Execução dinâmica em PHP", categoria: "aplicacao", severidade: "critica", confianca: "alta", arquivos: /\.php$/i, padrao: /\beval\s*\(/, impacto: "Dados controlados por usuário podem resultar em execução de código PHP.", recomendacao: "Remova eval e implemente lógica explícita.", referencia: "https://owasp.org/www-community/attacks/Code_Injection" },
  { id: "php-unserialize", titulo: "Desserialização em PHP", categoria: "aplicacao", severidade: "alta", confianca: "media", arquivos: /\.php$/i, padrao: /\bunserialize\s*\(/, impacto: "Objetos manipulados podem acionar cadeias perigosas durante a desserialização.", recomendacao: "Use JSON e valide o esquema dos dados.", referencia: "https://owasp.org/www-community/vulnerabilities/Deserialization_of_untrusted_data" },
  { id: "go-insecure-tls", titulo: "Validação TLS desabilitada em Go", categoria: "aplicacao", severidade: "alta", confianca: "alta", arquivos: /\.go$/i, padrao: /\bInsecureSkipVerify\s*:\s*true\b/, impacto: "A conexão fica suscetível a interceptação.", recomendacao: "Mantenha a verificação TLS e configure autoridades confiáveis.", referencia: "https://pkg.go.dev/crypto/tls" },
  { id: "c-unsafe", titulo: "Função insegura em C/C++", categoria: "aplicacao", severidade: "alta", confianca: "media", arquivos: /\.(?:c|h|cc|cpp|hpp)$/i, padrao: /\b(?:gets|strcpy|strcat|sprintf|system)\s*\(/, impacto: "A função pode facilitar estouro de buffer ou execução de comandos.", recomendacao: "Use alternativas com limites explícitos e valide tamanhos e entradas.", referencia: "https://wiki.sei.cmu.edu/confluence/display/c/SEI+CERT+C+Coding+Standard" },
  { id: "ruby-eval", titulo: "Execução ou desserialização insegura em Ruby", categoria: "aplicacao", severidade: "alta", confianca: "media", arquivos: /\.rb$/i, padrao: /\b(?:eval|YAML\.load|Marshal\.load)\s*\(/, impacto: "Dados não confiáveis podem executar código ou instanciar objetos perigosos.", recomendacao: "Evite avaliação dinâmica e use carregamento seguro com tipos permitidos.", referencia: "https://owasp.org/www-community/vulnerabilities/Deserialization_of_untrusted_data" },
  { id: "csharp-binaryformatter", titulo: "Desserialização insegura em C#", categoria: "aplicacao", severidade: "critica", confianca: "alta", arquivos: /\.cs$/i, padrao: /\bBinaryFormatter\b/, impacto: "Dados manipulados podem resultar em execução de código.", recomendacao: "Migre para um serializador seguro com tipos explícitos.", referencia: "https://learn.microsoft.com/dotnet/standard/serialization/binaryformatter-security-guide" },
  { id: "dependency-wildcard", titulo: "Dependência sem versão determinada", categoria: "supply-chain", severidade: "media", confianca: "alta", arquivos: /package\.json$/i, padrao: /"[^"\n]+"\s*:\s*"(?:\*|latest)"/, impacto: "A resolução pode mudar sem revisão e introduzir versões comprometidas ou incompatíveis.", recomendacao: "Fixe uma faixa de versão controlada e mantenha o lockfile versionado.", referencia: "https://docs.npmjs.com/cli/configuring-npm/package-lock-json" },
  { id: "dependency-git", titulo: "Dependência instalada diretamente de repositório Git", categoria: "supply-chain", severidade: "media", confianca: "media", arquivos: /(?:package\.json|requirements.*\.txt)$/i, padrao: /(?:git\+https?|github:|https?:\/\/github\.com\/[^\s"']+\.git)/i, impacto: "A origem pode ser mutável e contornar garantias do registro de pacotes.", recomendacao: "Use pacote publicado e versão ou commit imutável verificado.", referencia: "https://slsa.dev/spec/v1.0/threats-overview" },
];

function criarAchado(regra: Regra, arquivo: string, linha: number): Achado {
  const id = createHash("sha256").update(`${regra.id}:${arquivo}:${linha}`).digest("hex").slice(0, 16);
  return { id, regra: regra.id, titulo: regra.titulo, categoria: regra.categoria, severidade: regra.severidade, confianca: regra.confianca, arquivo, linha, impacto: regra.impacto, recomendacao: regra.recomendacao, referencia: regra.referencia };
}

export function analisarArquivos(arquivos: ArquivoAnalisado[]): Achado[] {
  const achados: Achado[] = [];
  const contagemRegra = new Map<string, number>();
  for (const arquivo of arquivos) {
    const linhas = arquivo.conteudo.split(/\r?\n/, 20_001);
    for (let indice = 0; indice < linhas.length; indice += 1) {
      const linha = linhas[indice] ?? "";
      if (linha.length > 10_000) continue;
      for (const regra of regras) {
        if (regra.arquivos && !regra.arquivos.test(arquivo.caminho)) continue;
        if ((contagemRegra.get(regra.id) ?? 0) >= 20) continue;
        regra.padrao.lastIndex = 0;
        if (regra.padrao.test(linha)) {
          achados.push(criarAchado(regra, arquivo.caminho, indice + 1));
          contagemRegra.set(regra.id, (contagemRegra.get(regra.id) ?? 0) + 1);
        }
      }
    }
  }
  const nomes = new Set(arquivos.map((a) => a.caminho.toLowerCase()));
  const bases = new Set([...nomes].map((nome) => path.posix.basename(nome)));
  const higiene: Array<[boolean, Regra]> = [
    [![...bases].some((n) => /^license(?:\.|$)/.test(n)), { id: "hygiene-license", titulo: "Licença não identificada", categoria: "higiene", severidade: "baixa", confianca: "media", padrao: /$^/, impacto: "Contribuidores e usuários podem não compreender os termos de uso.", recomendacao: "Adicione uma licença compatível com os objetivos do projeto.", referencia: "https://docs.github.com/pt/communities/setting-up-your-project-for-healthy-contributions/adding-a-license-to-a-repository" }],
    [!nomes.has("security.md") && !nomes.has(".github/security.md"), { id: "hygiene-security", titulo: "Política de segurança ausente", categoria: "higiene", severidade: "baixa", confianca: "alta", padrao: /$^/, impacto: "Pesquisadores podem não saber como relatar vulnerabilidades com segurança.", recomendacao: "Adicione SECURITY.md com canal e prazos para divulgação responsável.", referencia: "https://docs.github.com/pt/code-security/getting-started/adding-a-security-policy-to-your-repository" }],
    [![...bases].some((n) => /^(package-lock\.json|pnpm-lock\.yaml|yarn\.lock|uv\.lock|poetry\.lock|pipfile\.lock|gemfile\.lock|go\.sum|cargo\.lock)$/.test(n)), { id: "hygiene-lockfile", titulo: "Lockfile não identificado", categoria: "supply-chain", severidade: "baixa", confianca: "baixa", padrao: /$^/, impacto: "Instalações podem resolver versões diferentes ao longo do tempo.", recomendacao: "Versione o lockfile adequado ao gerenciador de dependências utilizado.", referencia: "https://slsa.dev/spec/v1.0/threats-overview" }],
  ];
  for (const [ausente, regra] of higiene) if (ausente) achados.push(criarAchado(regra, "(repositório)", 1));
  return achados.sort((a, b) => pesoSeveridade[b.severidade] - pesoSeveridade[a.severidade] || a.arquivo.localeCompare(b.arquivo));
}

export const pesoSeveridade: Record<Severidade, number> = { critica: 18, alta: 9, media: 4, baixa: 1, informativa: 0 };
const pesoCategoria: Record<Categoria, number> = { segredos: 1.6, infraestrutura: 1.2, aplicacao: 1, "supply-chain": 1, actions: 1.1, higiene: 0.7 };

export function calcularScore(achados: Achado[]): number {
  let deducao = 0;
  for (const achado of achados) {
    const confianca = achado.confianca === "alta" ? 1 : achado.confianca === "media" ? 0.75 : 0.45;
    deducao += pesoSeveridade[achado.severidade] * pesoCategoria[achado.categoria] * confianca;
  }
  let score = Math.max(0, Math.round(100 - deducao));
  const criticos = achados.filter((a) => a.severidade === "critica");
  const segredosCriticos = criticos.filter((a) => a.categoria === "segredos");
  if (segredosCriticos.length) score = Math.min(score, 35);
  if (criticos.length >= 2) score = Math.min(score, 25);
  if (criticos.length >= 4) score = Math.min(score, 10);
  return score;
}

export function classificacao(score: number): string {
  if (score >= 90) return "Excelente";
  if (score >= 75) return "Boa";
  if (score >= 55) return "Atenção necessária";
  if (score >= 30) return "Risco alto";
  return "Risco crítico";
}

export function criarRelatorio(repo: RepositorioGitHub, referencia: string, arquivos: ArquivoAnalisado[], bytes: number, ignorados: number, agora = new Date()): Relatorio {
  const achados = analisarArquivos(arquivos);
  const resumo = { segredos: 0, actions: 0, infraestrutura: 0, aplicacao: 0, "supply-chain": 0, higiene: 0 } satisfies Record<Categoria, number>;
  for (const achado of achados) resumo[achado.categoria] += 1;
  const score = calcularScore(achados);
  return { versao: "1.0", repositorio: { ...repo, referencia }, geradoEm: agora.toISOString(), score, classificacao: classificacao(score), resumo, achados, estatisticas: { arquivosAnalisados: arquivos.length, bytesAnalisados: bytes, arquivosIgnorados: ignorados }, aviso: "Análise estática automatizada: resultados podem conter falsos positivos e não substituem uma auditoria de segurança." };
}
