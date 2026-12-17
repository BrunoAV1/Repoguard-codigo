import { readFileSync } from "node:fs";
import { parse } from "smol-toml";
import { describe, expect, it } from "vitest";
import gerado from "../regras/segredos.json";
import { analisar, analisarArquivos, calcularScore, classificacao, criarRelatorio } from "../scanner";
import { entropia, mascarar, mascararLinha } from "../segredos";
import type { ArquivoAnalisado } from "../types";

const arquivo = (caminho: string, conteudo: string): ArquivoAnalisado => ({ caminho, conteudo, tamanho: Buffer.byteLength(conteudo) });
// Segredos falsos montados em tempo de execução, para que nenhum valor com formato de credencial fique literal no código.
const j = (...partes: string[]) => partes.join("");
const AWS = j("AK", "IA", "QWERTYUIOPASDFGH");
const GH = j("gh", "p_", "a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8");
const base = [arquivo("LICENSE", "MIT"), arquivo("SECURITY.md", "Contato")];
const regras = (achados: { regra: string }[]) => new Set(achados.map((a) => a.regra));

describe("regras compartilhadas com o CommitGuard", () => {
  it("o JSON gerado está em dia com regras/segredos.toml", () => {
    const toml = parse(readFileSync("regras/segredos.toml", "utf8")) as { rule: unknown[]; file: unknown[] };
    expect(gerado.rule).toEqual(toml.rule);
    expect(gerado.file).toEqual(toml.file);
  });
});

describe("segredos", () => {
  it("detecta e nunca devolve o valor real, nem no trecho de código", () => {
    const achados = analisarArquivos([arquivo("src/config.ts", `const a = 1;\nconst key = "${AWS}";\nconst b = 2;`), ...base]);
    const [achado] = achados;
    expect(achado?.regra).toBe("aws-access-key-id");
    expect(achado?.linha).toBe(2);
    expect(achado?.trecho?.inicio).toBe(1);
    expect(achado?.trecho?.linhas).toHaveLength(3);
    expect(JSON.stringify(achados)).not.toContain(AWS);
  });

  it("mascara segredos nas linhas de contexto também", () => {
    const conteudo = `TOKEN = "${GH}"\nexec(cmd)\n`;
    const [achado] = analisarArquivos([arquivo("x.php", conteudo.replace("exec", "eval")), ...base]).filter((a) => a.regra === "php-eval");
    expect(achado?.trecho?.linhas.join("\n")).not.toContain(GH);
  });

  it("ignora chaves de documentação e variáveis de ambiente", () => {
    const achados = analisarArquivos([
      arquivo("README.md", j("AKIA", "IOSFODNN7", "EXAMPLE")),
      arquivo("db.ts", 'const url = "postgres://app:${DB_PASS}@db/app"; const password = process.env.DB_PASSWORD;'),
      ...base,
    ]);
    expect(achados.filter((a) => a.categoria === "segredos")).toEqual([]);
  });

  it("detecta senha em application.properties (sem aspas)", () => {
    const achados = analisarArquivos([arquivo("src/main/resources/application.properties", j("spring.datasource.password=", "S3nh4F0rt3")), ...base]);
    expect(regras(achados)).toContain("secret-generic");
  });

  it("arquivos sensíveis são acusados pelo nome, inclusive os que não são lidos", () => {
    const achados = analisarArquivos(base, ["LICENSE", "SECURITY.md", ".env", ".env.example", "certs/prod.pem"]);
    expect(achados.filter((a) => a.regra.startsWith("file-")).map((a) => a.arquivo).sort()).toEqual([".env", "certs/prod.pem"]);
  });

  it("em pastas de teste o achado fica com confiança baixa e não derruba a nota", () => {
    const achados = analisarArquivos([arquivo("tests/fixtures/config.ts", `k = "${AWS}"`), ...base]);
    expect(achados[0]?.confianca).toBe("baixa");
    expect(calcularScore(achados)).toBeGreaterThan(35);
  });

  it("aplica teto quando há segredo crítico real", () => {
    expect(calcularScore(analisarArquivos([arquivo("config.ts", `k = "${AWS}"`)]))).toBeLessThanOrEqual(35);
  });

  it("conta os achados omitidos pelo teto por regra", () => {
    const linhas = Array.from({ length: 25 }, () => `k = "${AWS}"`).join("\n");
    const { achados, omitidos } = analisar([arquivo("a.ts", linhas), ...base]);
    expect(achados.filter((a) => a.regra === "aws-access-key-id")).toHaveLength(20);
    expect(omitidos).toBe(5);
  });
});

describe("infraestrutura e código", () => {
  it("cobre Dockerfile, Go e Python", () => {
    const achados = analisarArquivos([arquivo("Dockerfile", "FROM node:latest\nUSER root"), arquivo("main.go", "InsecureSkipVerify: true"), arquivo("app.py", "pickle.loads(data)")]);
    for (const r of ["docker-latest", "docker-root", "go-insecure-tls", "python-deserialization"]) expect(regras(achados)).toContain(r);
  });

  it("acusa Dockerfile que nunca declara USER", () => {
    const achados = analisarArquivos([arquivo("api/Dockerfile", "FROM node:22-alpine\nCOPY . .\nCMD node server.js"), ...base]);
    expect(achados.find((a) => a.regra === "docker-no-user")?.linha).toBe(1);
  });

  it("lockfile só é cobrado quando existe manifesto de dependências", () => {
    expect(regras(analisarArquivos(base))).not.toContain("hygiene-lockfile");
    expect(regras(analisarArquivos([...base, arquivo("package.json", "{}")]))).toContain("hygiene-lockfile");
  });
});

describe("utilitários", () => {
  it("entropia e máscara", () => {
    expect(entropia("aaaa")).toBe(0);
    expect(entropia("abcd")).toBe(2);
    expect(mascarar(GH)).not.toContain(GH.slice(4, -2));
    expect(mascararLinha("a.ts", `x = "${GH}" // commitguard:ignore`)).not.toContain(GH);
  });

  it("classifica todas as faixas", () => {
    expect([classificacao(95), classificacao(80), classificacao(60), classificacao(40), classificacao(10)]).toEqual(["Excelente", "Boa", "Atenção necessária", "Risco alto", "Risco crítico"]);
  });

  it("gera relatório determinístico para uma data informada", () => {
    const relatorio = criarRelatorio({ proprietario: "dono", nome: "repo", url: "https://github.com/dono/repo" }, "main", [arquivo("LICENSE", "MIT")], 3, 0, new Date("2026-01-01T00:00:00Z"));
    expect(relatorio.geradoEm).toBe("2026-01-01T00:00:00.000Z");
    expect(relatorio.versao).toBe("1.1");
    expect(relatorio.estatisticas.achadosOmitidos).toBe(0);
  });
});
