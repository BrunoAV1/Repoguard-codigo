import { beforeEach, describe, expect, it } from "vitest";
import { NextRequest } from "next/server";
import { GET, POST } from "../route";
import { limparLimitesParaTeste } from "@/lib/rate-limit";

describe("segurança da API de análise", () => {
  beforeEach(limparLimitesParaTeste);
  it("recusa métodos de leitura", async () => expect((await GET()).status).toBe(405));
  it("recusa corpo acima de 2048 bytes antes de processar", async () => {
    const request = new NextRequest("http://localhost/api/scan", { method: "POST", headers: { "content-type": "application/json", "content-length": "3000" }, body: JSON.stringify({ url: "x" }) });
    expect((await POST(request)).status).toBe(413);
  });
  it("recusa JSON inválido", async () => {
    const request = new NextRequest("http://localhost/api/scan", { method: "POST", headers: { "content-type": "application/json" }, body: "{" });
    const response = await POST(request);
    expect(response.status).toBe(400);
    expect(await response.json()).toEqual({ erro: "O corpo da solicitação deve ser um JSON válido." });
  });
  it("recusa campos adicionais", async () => {
    const request = new NextRequest("http://localhost/api/scan", { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ url: "https://github.com/a/b", admin: true }) });
    expect((await POST(request)).status).toBe(400);
  });
});
