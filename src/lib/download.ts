import { z } from "zod";
import { extrairTarGzSeguro, LIMITES, type ResultadoArquivo } from "./archive";
import { ScanError } from "./errors";
import { githubHeaders, type RepositorioGitHub } from "./github";

const repoResposta = z.object({ private: z.boolean(), default_branch: z.string().min(1).max(255), archived: z.boolean().optional() });

async function fetchComPrazo(url: string, init: RequestInit, prazoMs: number): Promise<Response> {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), prazoMs);
  try { return await fetch(url, { ...init, signal: controller.signal }); }
  catch { throw new ScanError("O GitHub não respondeu dentro do prazo.", 504); }
  finally { clearTimeout(timer); }
}

async function lerRespostaLimitada(response: Response): Promise<Uint8Array> {
  const declarado = Number(response.headers.get("content-length") ?? 0);
  if (declarado > LIMITES.compactado) throw new ScanError("O repositório excede o limite de download.", 413);
  if (!response.body) throw new ScanError("O GitHub retornou uma resposta vazia.", 502);
  const reader = response.body.getReader();
  const partes: Uint8Array[] = [];
  let total = 0;
  while (true) {
    const { done, value } = await reader.read();
    if (done) break;
    total += value.byteLength;
    if (total > LIMITES.compactado) { await reader.cancel(); throw new ScanError("O repositório excede o limite de download.", 413); }
    partes.push(value);
  }
  const resultado = new Uint8Array(total);
  let posicao = 0;
  for (const parte of partes) { resultado.set(parte, posicao); posicao += parte.byteLength; }
  return resultado;
}

export async function baixarRepositorioSeguro(repo: RepositorioGitHub): Promise<ResultadoArquivo & { referencia: string }> {
  const apiUrl = `https://api.github.com/repos/${encodeURIComponent(repo.proprietario)}/${encodeURIComponent(repo.nome)}`;
  const metadataResponse = await fetchComPrazo(apiUrl, { headers: githubHeaders(), cache: "no-store", redirect: "error" }, 8_000);
  if (metadataResponse.status === 404) throw new ScanError("Repositório público não encontrado.", 404);
  if (metadataResponse.status === 403 || metadataResponse.status === 429) throw new ScanError("O limite temporário do GitHub foi atingido. Tente novamente mais tarde.", 429);
  if (!metadataResponse.ok) throw new ScanError("Não foi possível validar o repositório no GitHub.", 502);
  const metadata = repoResposta.safeParse(await metadataResponse.json());
  if (!metadata.success || metadata.data.private) throw new ScanError("Somente repositórios públicos podem ser analisados.", 400);

  const referencia = metadata.data.default_branch;
  const archiveUrl = `https://codeload.github.com/${encodeURIComponent(repo.proprietario)}/${encodeURIComponent(repo.nome)}/tar.gz/${encodeURIComponent(referencia)}`;
  const archiveResponse = await fetchComPrazo(archiveUrl, {
    headers: { "User-Agent": "RepoGuard/1.0", Accept: "application/x-gzip" }, cache: "no-store", redirect: "error",
  }, 15_000);
  if (!archiveResponse.ok) throw new ScanError("Não foi possível baixar o conteúdo do repositório.", 502);
  const tipo = archiveResponse.headers.get("content-type")?.toLowerCase() ?? "";
  if (tipo && !tipo.includes("gzip") && !tipo.includes("octet-stream")) throw new ScanError("O GitHub retornou um formato inesperado.", 502);
  const compactado = await lerRespostaLimitada(archiveResponse);
  return { ...(await extrairTarGzSeguro(compactado)), referencia };
}
