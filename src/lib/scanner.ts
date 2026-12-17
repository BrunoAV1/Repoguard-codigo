import { createHash } from "node:crypto";
import path from "node:path";
import type { Achado, ArquivoAnalisado, Categoria, Confianca, Relatorio, Severidade, Trecho } from "./types";
import { arquivoSensivel, encontrarSegredos, mascararLinha, regrasArquivo, regrasSegredo } from "./segredos";
import type { RepositorioGitHub } from "./github";

interface Regra {
  id: string; titulo: string; categoria: Categoria; severidade: Severidade; confianca: Confianca;
  arquivos?: RegExp; padrao: RegExp; impacto: string; recomendacao: string; referencia: string;
}

const regras: Regra[] = [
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

const REFERENCIA_SEGREDOS = "https://docs.github.com/pt/authentication/keeping-your-account-and-data-secure/removing-sensitive-data-from-a-repository";
const IMPACTO_SEGREDO = "Qualquer pessoa com acesso ao repositório, ou ao histórico dele, consegue usar essa credencial.";
const LIMITE_POR_REGRA = 20;
const CONTEXTO = 2;
const LARGURA_MAXIMA = 220;
/** Pastas onde segredos costumam ser amostras: o achado continua, mas com confiança baixa. */
const CAMINHO_DE_TESTE = /(?:^|\/)(?:tests?|__tests__|spec|fixtures?|examples?|exemplos?|docs?|samples?)\//i;

interface Base { id: string; titulo: string; categoria: Categoria; severidade: Severidade; confianca: Confianca; impacto: string; recomendacao: string; referencia: string }

function cortar(linha: string): string {
  return linha.length > LARGURA_MAXIMA ? `${linha.slice(0, LARGURA_MAXIMA)}…` : linha;
}

function criarTrecho(arquivo: ArquivoAnalisado, linhas: string[], indice: number): Trecho {
  const inicio = Math.max(0, indice - CONTEXTO);
  const fim = Math.min(linhas.length, indice + CONTEXTO + 1);
  // toda linha do trecho passa pela máscara, não só a do achado: o contexto também pode ter segredo
  return { inicio: inicio + 1, linhas: linhas.slice(inicio, fim).map((l) => cortar(mascararLinha(arquivo.caminho, l))) };
}

function criarAchado(regra: Base, arquivo: string, linha: number, extra: Partial<Achado> = {}): Achado {
  const id = createHash("sha256").update(`${regra.id}:${arquivo}:${linha}:${extra.coluna ?? 0}`).digest("hex").slice(0, 16);
  return { id, regra: regra.id, titulo: regra.titulo, categoria: regra.categoria, severidade: regra.severidade, confianca: regra.confianca, arquivo, linha, impacto: regra.impacto, recomendacao: regra.recomendacao, referencia: regra.referencia, ...extra };
}

export interface ResultadoAnalise { achados: Achado[]; omitidos: number }

/**
 * @param arquivos  arquivos de texto lidos do repositório
 * @param caminhos  TODOS os caminhos do repositório (inclusive binários e ignorados) — usado nas regras de nome de arquivo
 */
export function analisar(arquivos: ArquivoAnalisado[], caminhos: string[] = arquivos.map((a) => a.caminho)): ResultadoAnalise {
  const achados: Achado[] = [];
  const contagem = new Map<string, number>();
  let omitidos = 0;
  const registrar = (achado: Achado) => {
    const n = contagem.get(achado.regra) ?? 0;
    if (n >= LIMITE_POR_REGRA) { omitidos += 1; return; }
    contagem.set(achado.regra, n + 1);
    achados.push(achado);
  };

  for (const arquivo of arquivos) {
    const linhas = arquivo.conteudo.split(/\r?\n/, 20_001);
    if (linhas.length > 1 && linhas.at(-1) === "") linhas.pop(); // quebra de linha final não é uma linha
    const deTeste = CAMINHO_DE_TESTE.test(arquivo.caminho);
    for (let indice = 0; indice < linhas.length; indice += 1) {
      const linha = linhas[indice] ?? "";
      if (linha.length > 10_000) continue;

      for (const s of encontrarSegredos(arquivo.caminho, linha)) {
        const confianca: Confianca = deTeste ? "baixa" : s.generica || s.regra === "jwt" ? "media" : "alta";
        registrar(criarAchado(
          { id: s.regra, titulo: s.generica ? s.nome : `${s.nome} exposto`, categoria: "segredos", severidade: s.severidade, confianca, impacto: IMPACTO_SEGREDO, recomendacao: s.recomendacao, referencia: REFERENCIA_SEGREDOS },
          arquivo.caminho, indice + 1, { coluna: s.inicio + 1, trecho: criarTrecho(arquivo, linhas, indice) },
        ));
      }

      for (const regra of regras) {
        if (regra.arquivos && !regra.arquivos.test(arquivo.caminho)) continue;
        regra.padrao.lastIndex = 0;
        const m = regra.padrao.exec(linha);
        if (m) registrar(criarAchado(regra, arquivo.caminho, indice + 1, { coluna: m.index + 1, trecho: criarTrecho(arquivo, linhas, indice) }));
      }
    }

    // Dockerfile que nunca troca de usuário roda como root por padrão
    if (/(?:^|\/)dockerfile$/i.test(arquivo.caminho) && /^\s*FROM\s/im.test(arquivo.conteudo) && !/^\s*USER\s+/im.test(arquivo.conteudo)) {
      const indice = Math.max(0, linhas.findLastIndex((l) => /^\s*FROM\s/i.test(l)));
      registrar(criarAchado(
        { id: "docker-no-user", titulo: "Dockerfile sem instrução USER", categoria: "infraestrutura", severidade: "media", confianca: "alta", impacto: "Sem USER, o processo do contêiner roda como root.", recomendacao: "Crie um usuário sem privilégios (RUN adduser …) e declare USER antes do CMD/ENTRYPOINT.", referencia: "https://docs.docker.com/build/building/best-practices/#user" },
        arquivo.caminho, indice + 1, { trecho: criarTrecho(arquivo, linhas, indice) },
      ));
    }
  }

  for (const caminho of caminhos) {
    const regra = arquivoSensivel(caminho);
    if (regra) registrar(criarAchado(
      { id: `file-${regra.id}`, titulo: "Arquivo sensível versionado", categoria: "segredos", severidade: regra.severidade, confianca: CAMINHO_DE_TESTE.test(caminho) ? "baixa" : "alta", impacto: "Esse tipo de arquivo costuma guardar credenciais, chaves ou estado com segredos em texto puro.", recomendacao: regra.recomendacao, referencia: REFERENCIA_SEGREDOS },
      caminho, 0,
    ));
  }

  const nomes = new Set(caminhos.map((a) => a.toLowerCase()));
  const bases = new Set([...nomes].map((nome) => path.posix.basename(nome)));
  const higiene: Array<[boolean, Base]> = [
    [![...bases].some((n) => /^licen[sc]e(?:\.|$)/.test(n)), { id: "hygiene-license", titulo: "Licença não identificada", categoria: "higiene", severidade: "baixa", confianca: "media", impacto: "Sem licença, ninguém sabe se pode usar, copiar ou contribuir com o código.", recomendacao: "Adicione um arquivo LICENSE (MIT, Apache-2.0, GPL…) compatível com o objetivo do projeto.", referencia: "https://choosealicense.com/" }],
    [!nomes.has("security.md") && !nomes.has(".github/security.md") && !nomes.has("docs/security.md"), { id: "hygiene-security", titulo: "Política de segurança ausente", categoria: "higiene", severidade: "baixa", confianca: "alta", impacto: "Quem encontrar uma falha não sabe como avisar sem expor o problema em público.", recomendacao: "Adicione SECURITY.md com canal de contato e prazo de resposta.", referencia: "https://docs.github.com/pt/code-security/getting-started/adding-a-security-policy-to-your-repository" }],
    [nomes.has("package.json") || nomes.has("requirements.txt") || nomes.has("pyproject.toml") || nomes.has("go.mod") || nomes.has("gemfile") || nomes.has("cargo.toml")
      ? ![...bases].some((n) => /^(package-lock\.json|npm-shrinkwrap\.json|pnpm-lock\.yaml|yarn\.lock|bun\.lockb?|uv\.lock|poetry\.lock|pipfile\.lock|gemfile\.lock|go\.sum|cargo\.lock)$/.test(n))
      : false,
    { id: "hygiene-lockfile", titulo: "Lockfile não versionado", categoria: "supply-chain", severidade: "baixa", confianca: "media", impacto: "Cada instalação pode resolver versões diferentes das dependências.", recomendacao: "Versione o lockfile do seu gerenciador de pacotes.", referencia: "https://docs.npmjs.com/cli/configuring-npm/package-lock-json" }],
  ];
  for (const [ausente, regra] of higiene) if (ausente) achados.push(criarAchado(regra, "(repositório)", 0));

  achados.sort((a, b) => pesoSeveridade[b.severidade] - pesoSeveridade[a.severidade] || a.arquivo.localeCompare(b.arquivo) || a.linha - b.linha);
  return { achados, omitidos };
}

/** Compatibilidade com a API antiga. */
export function analisarArquivos(arquivos: ArquivoAnalisado[], caminhos?: string[]): Achado[] {
  return analisar(arquivos, caminhos).achados;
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
  const segredosCriticos = criticos.filter((a) => a.categoria === "segredos" && a.confianca !== "baixa");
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

export function criarRelatorio(repo: RepositorioGitHub, referencia: string, arquivos: ArquivoAnalisado[], bytes: number, ignorados: number, agora = new Date(), caminhos?: string[]): Relatorio {
  const { achados, omitidos } = analisar(arquivos, caminhos);
  const resumo = { segredos: 0, actions: 0, infraestrutura: 0, aplicacao: 0, "supply-chain": 0, higiene: 0 } satisfies Record<Categoria, number>;
  for (const achado of achados) resumo[achado.categoria] += 1;
  const score = calcularScore(achados);
  return {
    versao: "1.1", repositorio: { ...repo, referencia }, geradoEm: agora.toISOString(), score, classificacao: classificacao(score), resumo, achados,
    estatisticas: { arquivosAnalisados: arquivos.length, bytesAnalisados: bytes, arquivosIgnorados: ignorados, achadosOmitidos: omitidos },
    aviso: "Análise estática automatizada: pode haver falsos positivos e problemas que as regras não cobrem. Não substitui uma auditoria.",
  };
}

/** Quantidade de regras por categoria, para a página explicar o que é verificado. */
export function catalogo(): Record<Categoria, number> {
  const contagem = { segredos: regrasSegredo.length + 1 + regrasArquivo.length, actions: 0, infraestrutura: 1, aplicacao: 0, "supply-chain": 1, higiene: 2 } satisfies Record<Categoria, number>;
  for (const regra of regras) contagem[regra.categoria] += 1;
  return contagem;
}
