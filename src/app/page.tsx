import { RepoGuardApp } from "@/components/repoguard-app";
import { catalogo } from "@/lib/scanner";

// O catálogo é calculado no servidor porque o scanner depende de node:crypto.
export default function PaginaInicial() {
  return <RepoGuardApp catalogo={catalogo()} />;
}
