// Converte regras/segredos.toml (o mesmo arquivo usado pelo CommitGuard) em JSON importável.
//
//   npm run regras            -> regenera src/lib/regras/segredos.json
//   npm run regras -- --check -> falha se o JSON estiver desatualizado (usado no CI)
//
// O JSON gerado é versionado de propósito: o build da Vercel não precisa ler TOML em runtime.
import { readFileSync, writeFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { parse } from "smol-toml";

const raiz = fileURLToPath(new URL("..", import.meta.url));
const origem = `${raiz}regras/segredos.toml`;
const destino = `${raiz}src/lib/regras/segredos.json`;

const dados = parse(readFileSync(origem, "utf8"));
for (const regra of dados.rule ?? []) new RegExp(regra.regex, regra.case_insensitive ? "i" : ""); // valida no JS

const json = `${JSON.stringify(
  { version: dados.version, rule: dados.rule ?? [], generic: dados.generic ?? {}, file: dados.file ?? [] },
  null,
  2,
)}\n`;

if (process.argv.includes("--check")) {
  let atual = "";
  try { atual = readFileSync(destino, "utf8"); } catch { /* ausente */ }
  if (atual !== json) {
    console.error("src/lib/regras/segredos.json está desatualizado. Rode: npm run regras");
    process.exit(1);
  }
  console.log("regras sincronizadas.");
} else {
  writeFileSync(destino, json);
  console.log(`${dados.rule.length} regras de segredo + ${dados.file.length} regras de arquivo -> ${destino}`);
}
