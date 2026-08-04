import { z } from "zod";

const parteSchema = z.string().min(1).max(100).regex(/^[A-Za-z0-9_.-]+$/);

export interface RepositorioGitHub { proprietario: string; nome: string; url: string }

export function parseGitHubUrl(input: string): RepositorioGitHub {
  let url: URL;
  try { url = new URL(input.trim()); } catch { throw new Error("Informe uma URL válida do GitHub."); }
  if (url.protocol !== "https:" || url.hostname.toLowerCase() !== "github.com" || url.username || url.password || url.port) {
    throw new Error("Use uma URL HTTPS de github.com.");
  }
  const partes = url.pathname.split("/").filter(Boolean);
  if (partes.length !== 2) throw new Error("Use o formato https://github.com/proprietario/repositorio.");
  const proprietario = parteSchema.parse(partes[0]);
  const nome = parteSchema.parse(partes[1]?.replace(/\.git$/i, ""));
  return { proprietario, nome, url: `https://github.com/${proprietario}/${nome}` };
}

export function githubHeaders(): HeadersInit {
  const headers: Record<string, string> = {
    Accept: "application/vnd.github+json",
    "User-Agent": "RepoGuard/1.0",
    "X-GitHub-Api-Version": "2022-11-28",
  };
  if (process.env.GITHUB_TOKEN) headers.Authorization = `Bearer ${process.env.GITHUB_TOKEN}`;
  return headers;
}
