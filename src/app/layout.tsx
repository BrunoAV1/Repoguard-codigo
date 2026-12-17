import type { Metadata } from "next";
import { headers } from "next/headers";
import "@fontsource/ibm-plex-sans/400.css";
import "@fontsource/ibm-plex-sans/600.css";
import "@fontsource/ibm-plex-sans-condensed/500.css";
import "@fontsource/ibm-plex-sans-condensed/600.css";
import "@fontsource/ibm-plex-mono/400.css";
import "@fontsource/ibm-plex-mono/600.css";
import "./globals.css";

export async function generateMetadata(): Promise<Metadata> {
  const cabecalhos = await headers();
  const host = cabecalhos.get("x-forwarded-host") ?? cabecalhos.get("host") ?? "localhost:3000";
  const protocolo = cabecalhos.get("x-forwarded-proto") === "http" ? "http" : host.startsWith("localhost") ? "http" : "https";
  let base: URL;
  try { base = new URL(process.env.NEXT_PUBLIC_SITE_URL || `${protocolo}://${host}`); }
  catch { base = new URL("http://localhost:3000"); }
  const titulo = "RepoGuard: inspeção de segurança de repositórios públicos";
  const descricao = "Cole o endereço de um repositório do GitHub e veja, linha por linha, segredos expostos, workflows frágeis e código inseguro.";
  return {
    metadataBase: base,
    title: titulo,
    description: descricao,
    applicationName: "RepoGuard",
    robots: { index: true, follow: true },
    openGraph: { title: titulo, description: descricao, locale: "pt_BR", type: "website", images: [{ url: "/og.png", width: 1200, height: 630, alt: "RepoGuard: trecho de código com uma senha exposta marcada na linha 14" }] },
    twitter: { card: "summary_large_image", title: titulo, description: descricao, images: ["/og.png"] },
  };
}

export const viewport = { themeColor: "#dfe4e8" };

export default function RootLayout({ children }: Readonly<{ children: React.ReactNode }>) {
  return <html lang="pt-BR"><body>{children}</body></html>;
}
