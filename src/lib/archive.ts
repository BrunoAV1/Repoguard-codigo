import { gunzipSync } from "node:zlib";
import * as tar from "tar-stream";
import path from "node:path";
import { ScanError } from "./errors";
import type { ArquivoAnalisado } from "./types";

export const LIMITES = {
  compactado: 15 * 1024 * 1024,
  descompactado: 40 * 1024 * 1024,
  arquivo: 512 * 1024,
  arquivos: 2_500,
  arquivosAnalisados: 1_500,
} as const;

const extensoesTexto = new Set([
  ".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".py", ".java", ".kt", ".kts", ".php", ".go",
  ".c", ".h", ".cc", ".cpp", ".hpp", ".rb", ".cs", ".json", ".yaml", ".yml", ".toml", ".tf", ".tfvars",
  ".xml", ".gradle", ".properties", ".conf", ".config", ".ini", ".env", ".sh", ".ps1", ".dockerfile", ".lock", ".md",
]);
const nomesTexto = new Set(["dockerfile", "makefile", "gemfile", "rakefile", "pipfile", "procfile"]);

function caminhoSeguro(caminhoOriginal: string): string {
  if (!caminhoOriginal || caminhoOriginal.includes("\\") || caminhoOriginal.includes("\0") || path.posix.isAbsolute(caminhoOriginal)) {
    throw new ScanError("O arquivo compactado contém um caminho inválido.", 422);
  }
  const normalizado = path.posix.normalize(caminhoOriginal);
  if (normalizado === ".." || normalizado.startsWith("../") || /^[A-Za-z]:/.test(normalizado)) {
    throw new ScanError("O arquivo compactado contém tentativa de travessia de diretório.", 422);
  }
  const partes = normalizado.split("/");
  return partes.length > 1 ? partes.slice(1).join("/") : normalizado;
}

function deveAnalisar(caminho: string): boolean {
  const base = path.posix.basename(caminho).toLowerCase();
  const ext = path.posix.extname(base);
  return extensoesTexto.has(ext) || nomesTexto.has(base) || base.startsWith(".env") || caminho.startsWith(".github/workflows/");
}

export interface ResultadoArquivo { arquivos: ArquivoAnalisado[]; ignorados: number; bytes: number; caminhos: string[] }

export async function extrairTarGzSeguro(compactado: Uint8Array): Promise<ResultadoArquivo> {
  if (compactado.byteLength > LIMITES.compactado) throw new ScanError("O repositório excede o limite de download.", 413);
  let descompactado: Buffer;
  try {
    descompactado = gunzipSync(compactado, { maxOutputLength: LIMITES.descompactado });
  } catch {
    throw new ScanError("O arquivo compactado é inválido ou excede o limite de descompressão.", 422);
  }

  return new Promise((resolve, reject) => {
    const extract = tar.extract();
    const arquivos: ArquivoAnalisado[] = [];
    const caminhos: string[] = [];
    let entradas = 0;
    let ignorados = 0;
    let bytes = 0;
    let finalizado = false;
    const falhar = (erro: unknown) => {
      if (finalizado) return;
      finalizado = true;
      reject(erro instanceof ScanError ? erro : new ScanError("Não foi possível ler o arquivo do repositório.", 422));
    };

    extract.on("entry", (header, stream, next) => {
      try {
        entradas += 1;
        if (entradas > LIMITES.arquivos) throw new ScanError("O repositório contém arquivos demais para análise segura.", 413);
        const caminho = caminhoSeguro(header.name);
        if (header.type === "file" && caminho) caminhos.push(caminho);
        if (header.type !== "file" || !caminho || !deveAnalisar(caminho) || arquivos.length >= LIMITES.arquivosAnalisados) {
          ignorados += header.type === "file" ? 1 : 0;
          stream.resume();
          stream.once("end", next);
          return;
        }
        if ((header.size ?? 0) > LIMITES.arquivo) {
          ignorados += 1;
          stream.resume();
          stream.once("end", next);
          return;
        }
        const partes: Buffer[] = [];
        let tamanho = 0;
        stream.on("data", (parte: Buffer) => {
          tamanho += parte.length;
          if (tamanho > LIMITES.arquivo) { stream.destroy(new ScanError("Um arquivo excede o limite individual.", 413)); return; }
          partes.push(parte);
        });
        stream.on("error", falhar);
        stream.on("end", () => {
          const conteudoBuffer = Buffer.concat(partes);
          if (conteudoBuffer.includes(0)) ignorados += 1;
          else {
            const conteudo = conteudoBuffer.toString("utf8");
            arquivos.push({ caminho, conteudo, tamanho });
            bytes += tamanho;
          }
          next();
        });
      } catch (erro) { stream.resume(); falhar(erro); }
    });
    extract.on("finish", () => {
      if (finalizado) return;
      finalizado = true;
      resolve({ arquivos, ignorados, bytes, caminhos });
    });
    extract.on("error", falhar);
    extract.end(descompactado);
  });
}
