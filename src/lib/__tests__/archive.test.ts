import { gzipSync } from "node:zlib";
import * as tar from "tar-stream";
import { describe, expect, it } from "vitest";
import { extrairTarGzSeguro, LIMITES } from "../archive";

async function pacote(entradas: Array<{ nome: string; conteudo: string | Buffer }>): Promise<Buffer> {
  const pack = tar.pack();
  const partes: Buffer[] = [];
  const pronto = new Promise<Buffer>((resolve, reject) => { pack.on("data", (p: Buffer) => partes.push(p)); pack.on("end", () => resolve(gzipSync(Buffer.concat(partes)))); pack.on("error", reject); });
  for (const entrada of entradas) pack.entry({ name: entrada.nome }, entrada.conteudo);
  pack.finalize();
  return pronto;
}

describe("extração segura", () => {
  it("extrai somente texto relevante e remove a pasta raiz", async () => {
    const resultado = await extrairTarGzSeguro(await pacote([{ nome: "repo-main/src/app.ts", conteudo: "console.log('ok')" }, { nome: "repo-main/logo.png", conteudo: Buffer.from([0, 1, 2]) }]));
    expect(resultado.arquivos.map((a) => a.caminho)).toEqual(["src/app.ts"]);
    expect(resultado.ignorados).toBe(1);
  });
  it("rejeita arquivo compactado inválido", async () => await expect(extrairTarGzSeguro(Buffer.from("não é gzip"))).rejects.toThrow(/inválido|limite/));
  it("bloqueia travessia de diretório", async () => {
    await expect(extrairTarGzSeguro(await pacote([{ nome: "repo-main/../../fora.ts", conteudo: "segredo" }]))).rejects.toThrow(/travessia/);
  });
  it("bloqueia bomba de descompressão", async () => {
    const bomba = gzipSync(Buffer.alloc(LIMITES.descompactado + 1));
    await expect(extrairTarGzSeguro(bomba)).rejects.toThrow(/limite de descompressão/);
  });
  it("ignora arquivos individuais acima do limite", async () => {
    const resultado = await extrairTarGzSeguro(await pacote([{ nome: "repo-main/grande.ts", conteudo: Buffer.alloc(LIMITES.arquivo + 1, 65) }]));
    expect(resultado.arquivos).toHaveLength(0);
    expect(resultado.ignorados).toBe(1);
  });
});
