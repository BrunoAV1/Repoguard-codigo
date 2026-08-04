import { describe, expect, it } from "vitest";
import { analisarArquivos, calcularScore, classificacao, criarRelatorio } from "../scanner";
import type { ArquivoAnalisado } from "../types";

const arquivo = (caminho: string, conteudo: string): ArquivoAnalisado => ({ caminho, conteudo, tamanho: Buffer.byteLength(conteudo) });

describe("scanner", () => {
  it("detecta segredos sem incluir o valor no relatório", () => {
    const segredo = "AKIAABCDEFGHIJKLMNOP";
    const achados = analisarArquivos([arquivo("src/config.ts", `const key = \"${segredo}\";`), arquivo("LICENSE", "MIT"), arquivo("SECURITY.md", "Contato")]);
    expect(achados.some((a) => a.regra === "secret-aws")).toBe(true);
    expect(JSON.stringify(achados)).not.toContain(segredo);
  });
  it("cobre padrões de infraestrutura e várias linguagens", () => {
    const achados = analisarArquivos([arquivo("Dockerfile", "FROM node:latest\nUSER root"), arquivo("main.go", "InsecureSkipVerify: true"), arquivo("app.py", "pickle.loads(data)")]);
    expect(new Set(achados.map((a) => a.regra))).toEqual(expect.objectContaining(new Set(["docker-latest", "docker-root", "go-insecure-tls", "python-deserialization"])));
  });
  it("aplica teto quando há segredos críticos", () => {
    const achados = analisarArquivos([arquivo(".env", "AWS_ACCESS_KEY_ID=AKIAABCDEFGHIJKLMNOP")]);
    expect(calcularScore(achados)).toBeLessThanOrEqual(35);
  });
  it("classifica todas as faixas", () => {
    expect([classificacao(95), classificacao(80), classificacao(60), classificacao(40), classificacao(10)]).toEqual(["Excelente", "Boa", "Atenção necessária", "Risco alto", "Risco crítico"]);
  });
  it("gera relatório determinístico para uma data informada", () => {
    const relatorio = criarRelatorio({ proprietario: "dono", nome: "repo", url: "https://github.com/dono/repo" }, "main", [arquivo("LICENSE", "MIT")], 3, 0, new Date("2026-01-01T00:00:00Z"));
    expect(relatorio.geradoEm).toBe("2026-01-01T00:00:00.000Z");
    expect(relatorio.estatisticas.arquivosAnalisados).toBe(1);
  });
});
