import { NextRequest, NextResponse } from "next/server";
import { z } from "zod";
import { baixarRepositorioSeguro } from "@/lib/download";
import { ScanError } from "@/lib/errors";
import { parseGitHubUrl } from "@/lib/github";
import { verificarLimite } from "@/lib/rate-limit";
import { criarRelatorio } from "@/lib/scanner";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";
export const maxDuration = 60;

const entradaSchema = z.object({ url: z.string().trim().min(1).max(300) }).strict();

function resposta(erro: string, status: number) {
  return NextResponse.json({ erro }, { status, headers: { "Cache-Control": "no-store, max-age=0" } });
}

export async function POST(request: NextRequest) {
  const tamanhoDeclarado = Number(request.headers.get("content-length") ?? 0);
  if (tamanhoDeclarado > 2_048) return resposta("A solicitação excede o limite permitido.", 413);
  const ip = request.headers.get("x-vercel-forwarded-for")?.split(",")[0] ?? request.headers.get("x-forwarded-for")?.split(",")[0] ?? "local";
  if (!verificarLimite(ip.trim())) return resposta("Muitas análises em pouco tempo. Aguarde um minuto.", 429);

  try {
    const bytes = new Uint8Array(await request.arrayBuffer());
    if (bytes.byteLength > 2_048) return resposta("A solicitação excede o limite permitido.", 413);
    let json: unknown;
    try { json = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(bytes)); }
    catch { return resposta("O corpo da solicitação deve ser um JSON válido.", 400); }
    const entrada = entradaSchema.safeParse(json);
    if (!entrada.success) return resposta("Informe somente a URL de um repositório público válido.", 400);
    const repo = parseGitHubUrl(entrada.data.url);
    const download = await baixarRepositorioSeguro(repo);
    const relatorio = criarRelatorio(repo, download.referencia, download.arquivos, download.bytes, download.ignorados, new Date(), download.caminhos);
    return NextResponse.json(relatorio, { headers: { "Cache-Control": "no-store, max-age=0", "Content-Type": "application/json; charset=utf-8" } });
  } catch (erro) {
    if (erro instanceof ScanError) return resposta(erro.message, erro.status);
    if (erro instanceof z.ZodError || erro instanceof Error && erro.name === "ZodError") return resposta("A URL informada não é válida.", 400);
    if (erro instanceof Error && erro.message.includes("URL")) return resposta(erro.message, 400);
    return resposta("Não foi possível concluir a análise. Tente novamente.", 500);
  }
}

export function GET() { return resposta("Método não permitido.", 405); }
