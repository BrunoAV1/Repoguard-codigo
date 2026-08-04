import { afterEach, describe, expect, it, vi } from "vitest";
import { gzipSync } from "node:zlib";
import * as tar from "tar-stream";
import { baixarRepositorioSeguro } from "../download";

afterEach(() => vi.unstubAllGlobals());

describe("download seguro", () => {
  it("usa somente hosts fixos do GitHub", async () => {
    const pack = tar.pack(); const partes: Buffer[] = [];
    const arquivo = new Promise<Buffer>((resolve) => { pack.on("data", (p: Buffer) => partes.push(p)); pack.on("end", () => resolve(gzipSync(Buffer.concat(partes)))); });
    pack.entry({ name: "repo-main/app.ts" }, "const ok = true"); pack.finalize();
    const gzip = await arquivo;
    const corpo = new Uint8Array(gzip).buffer as ArrayBuffer;
    const mock = vi.fn().mockResolvedValueOnce(new Response(JSON.stringify({ private: false, default_branch: "main" }), { status: 200, headers: { "content-type": "application/json" } })).mockResolvedValueOnce(new Response(corpo, { status: 200, headers: { "content-type": "application/x-gzip" } }));
    vi.stubGlobal("fetch", mock);
    const resultado = await baixarRepositorioSeguro({ proprietario: "dono", nome: "repo", url: "https://github.com/dono/repo" });
    expect(mock.mock.calls.map((c) => new URL(c[0]).hostname)).toEqual(["api.github.com", "codeload.github.com"]);
    expect(resultado.arquivos).toHaveLength(1);
  });
  it("rejeita repositório privado", async () => {
    vi.stubGlobal("fetch", vi.fn().mockResolvedValue(new Response(JSON.stringify({ private: true, default_branch: "main" }), { status: 200 })));
    await expect(baixarRepositorioSeguro({ proprietario: "dono", nome: "privado", url: "https://github.com/dono/privado" })).rejects.toThrow(/públicos/);
  });
});
