# RepoGuard

Inspeção estática de segurança para repositórios públicos do GitHub. Você cola o endereço e recebe cada achado com o **trecho de código**, o motivo e a correção. Os segredos aparecem mascarados.

**[repoguard-codigo.vercel.app](https://repoguard-codigo.vercel.app/)**

![Relatório de exemplo](docs/relatorio.png)

> O relatório acima vem de um repositório de teste feito para ter problemas. Os valores mascarados são falsos.

## Por que eu fiz

Eu queria entender, na prática, o que um scanner de segredos e de configuração faz por baixo: de onde vem o código, como impedir que um tarball malicioso derrube o servidor, como decidir se `password = "x"` é segredo ou só um placeholder. Ferramentas como gitleaks, Semgrep e o secret scanning do GitHub fazem isso muito melhor. O RepoGuard serve para estudar e para dar uma primeira leitura rápida.

Ele tem um irmão: o **[CommitGuard](https://github.com/BrunoAV1/commitguard)**, um hook de pre-commit em Python. **Os dois usam o mesmo arquivo de regras de segredo** ([`regras/segredos.toml`](regras/segredos.toml)). O CommitGuard barra a chave antes do commit e o RepoGuard encontra o que já foi publicado.

## Como funciona

```
navegador ──POST /api/scan──▶ route.ts
                                │ 1. valida a URL (só https://github.com/dono/repo)
                                │ 2. rate limit por IP (5/min)
                                ▼
                          download.ts ──▶ api.github.com (é público? qual o branch padrão?)
                                │      ──▶ codeload.github.com (tar.gz do branch)
                                ▼
                          archive.ts   descompacta em memória, com limites
                                ▼
                          scanner.ts   regras por linha + regras por arquivo + higiene
                                │      segredos.ts (regras compartilhadas com o CommitGuard)
                                ▼
                          relatório JSON (nenhum segredo em texto puro)
```

### Download e extração defensivos

O conteúdo vem de terceiros, então tudo tem teto:

| Limite | Valor | Por quê |
|---|---|---|
| Tarball compactado | 15 MB | lido em stream e abortado ao passar do limite, sem confiar no `content-length` |
| Descompactado | 40 MB | `gunzipSync` com `maxOutputLength`, contra zip bomb |
| Entradas no tar | 2.500 | contra arquivo com milhões de entradas |
| Arquivos analisados | 1.500, até 512 KB cada | o resto entra como "ignorado" no relatório |

Caminhos com `..`, absolutos, com `\` ou com byte nulo derrubam a análise (path traversal). Arquivos com byte nulo são tratados como binários e pulados. As requisições ao GitHub usam `redirect: "error"` e têm prazo (8 s e 15 s).

### Regras

| Categoria | Exemplos | Onde |
|---|---|---|
| Segredos | 20 formatos (AWS, GitHub, Stripe, Mercado Pago, OpenAI, Anthropic, Discord, Telegram…), atribuições genéricas por entropia, arquivos `.env`/`.pem`/`id_rsa`/`.tfstate` | `regras/segredos.toml` |
| GitHub Actions | Action sem SHA, `pull_request_target`, `permissions: write-all` | `scanner.ts` |
| Infraestrutura | Dockerfile sem `USER` ou com `USER root`, Kubernetes privilegiado, Terraform com `0.0.0.0/0` | `scanner.ts` |
| Código | `eval`, `child_process`, `pickle`, `shell=True`, `BinaryFormatter`, `InsecureSkipVerify`… em 9 linguagens | `scanner.ts` |
| Dependências | versão `latest`/`*`, pacote direto do Git, lockfile ausente | `scanner.ts` |
| Higiene | `LICENSE`, `SECURITY.md` | `scanner.ts` |

**Segredos genéricos.** Uma regex como `password\s*=\s*".+"` gera falso positivo demais. O motor faz o seguinte:
1. acha atribuições (`nome = "valor"`, `"nome": "valor"`, `NOME=valor` em `.env`/`.properties`/YAML);
2. quebra o nome em partes (`dbPassword` vira `db` + `password`) e procura palavras-chave (`password`, `senha`, `secret`, `token`…);
3. descarta nomes que indicam que o valor não é o segredo (`password_label`, `token_url`, `MAX_TOKEN_LENGTH`);
4. descarta placeholders (`changeme`, `${DB_PASS}`, `<sua-chave>`, `process.env…`, URLs);
5. para senha, exige tamanho mínimo; para token, exige tamanho **e** entropia de Shannon ≥ 3,5 bits/caractere.

**Confiança.** Achados em `tests/`, `fixtures/`, `examples/` e `docs/` continuam aparecendo, mas com confiança baixa, e não derrubam a nota.

### Nota

Cada achado desconta `peso da severidade × peso da categoria × confiança`. Segredo crítico com confiança real limita a nota a 35. Dois críticos limitam a 25, e quatro a 10. A fórmula está em `calcularScore` e é propositalmente simples. Ela ordena prioridades, não mede segurança.

### O que o relatório nunca contém

O valor de um segredo. Toda linha do trecho (não só a do achado) passa por `mascararLinha`, e há teste garantindo que o segredo não aparece no JSON. Uma linha marcada com `commitguard:ignore` também é mascarada.

## Limitações conhecidas

- **Não lê o histórico do Git.** Um segredo apagado num commit antigo continua lá e não aparece aqui. Para isso, use `gitleaks detect` ou `trufflehog git`.
- **Não procura CVEs.** As dependências não são instaladas nem resolvidas. Para isso existem `npm audit`, `pip-audit` e o Dependabot.
- **Regras de linha não entendem fluxo de dados.** `eval(x)` é acusado mesmo quando `x` é constante.
- **O rate limit fica em memória.** Na Vercel, cada instância tem o próprio contador, então o limite é por instância e não global. Para algo sério, use Upstash ou Vercel KV.
- **Teto de 20 achados por regra**, para o relatório não virar uma lista infinita. O total omitido aparece no relatório.

## Rodando localmente

```bash
npm ci
cp .env.example .env.local   # GITHUB_TOKEN é opcional (aumenta a cota da API)
npm run dev
```

| Script | O que faz |
|---|---|
| `npm test` | testes (Vitest): scanner, extração, download, rota e interface |
| `npm run lint` / `npm run typecheck` | ESLint e TypeScript estrito |
| `npm run regras` | regenera `src/lib/regras/segredos.json` a partir do TOML |
| `npm run regras:check` | falha se o JSON estiver desatualizado (roda no CI) |

### Mexendo nas regras de segredo

O arquivo de origem é `regras/segredos.toml`, igual ao do CommitGuard. As regex precisam funcionar em Python e em JavaScript: sem grupos nomeados, sem flags inline e sem lookbehind (o teste do CommitGuard verifica isso). Depois de editar, rode `npm run regras` e versione os dois arquivos.

## Stack

Next.js 16 (App Router, rota em Node), React 19, TypeScript, Zod, tar-stream, Vitest e Testing Library. As fontes IBM Plex são servidas pelo próprio app, porque a CSP é `font-src 'self'`.

**Cabeçalhos de segurança:** CSP com nonce e `strict-dynamic`, `frame-ancestors 'none'`, `X-Content-Type-Options`, `Referrer-Policy`, `Permissions-Policy` e COOP/CORP (`next.config.ts` e `src/proxy.ts`).

## Licença

MIT. Veja [LICENSE](LICENSE). Para reportar vulnerabilidades, veja [SECURITY.md](SECURITY.md).
