import type { Metadata } from "next";
import { headers } from "next/headers";
import "./globals.css";

export async function generateMetadata(): Promise<Metadata> {
  const cabecalhos = await headers();
  const host = cabecalhos.get("x-forwarded-host") ?? cabecalhos.get("host") ?? "localhost:3000";
  const protocolo = cabecalhos.get("x-forwarded-proto") === "http" ? "http" : host.startsWith("localhost") ? "http" : "https";
  let base: URL;
  try { base = new URL(process.env.NEXT_PUBLIC_SITE_URL || `${protocolo}://${host}`); }
  catch { base = new URL("http://localhost:3000"); }
  const titulo = "RepoGuard — Segurança começa no repositório";
  const descricao = "Análise estática automatizada de segurança para repositórios públicos do GitHub.";
  return {
    metadataBase: base,
    title: titulo,
    description: descricao,
    applicationName: "RepoGuard",
    robots: { index: true, follow: true },
    openGraph: { title: titulo, description: descricao, locale: "pt_BR", type: "website", images: [{ url: "/og.png", width: 1792, height: 936, alt: "RepoGuard — A segurança começa no seu repositório." }] },
    twitter: { card: "summary_large_image", title: titulo, description: descricao, images: ["/og.png"] },
  };
}

export default function RootLayout({ children }: Readonly<{ children: React.ReactNode }>) {
  return <html lang="pt-BR"><body>{children}</body></html>;
}
