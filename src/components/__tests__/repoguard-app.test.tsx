import { fireEvent, render, screen } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import type { Relatorio } from "@/lib/types";
import { RepoGuardApp } from "../repoguard-app";

const campo = () => screen.getByLabelText("Endereço do repositório no GitHub");

const relatorio: Relatorio = {
  versao: "1.1",
  repositorio: { proprietario: "dono", nome: "repo", url: "https://github.com/dono/repo", referencia: "main" },
  geradoEm: "2026-01-01T00:00:00.000Z", score: 40, classificacao: "Risco alto",
  resumo: { segredos: 1, actions: 0, infraestrutura: 0, aplicacao: 1, "supply-chain": 0, higiene: 0 },
  achados: [
    { id: "a", regra: "github-token", titulo: "GitHub Token exposto", categoria: "segredos", severidade: "critica", confianca: "alta", arquivo: "src/a.ts", linha: 2, trecho: { inicio: 1, linhas: ["// x", 'const t = "ghp_************AB";'] }, impacto: "i", recomendacao: "r", referencia: "https://example.com" },
    { id: "b", regra: "js-eval", titulo: "Execução dinâmica com eval", categoria: "aplicacao", severidade: "alta", confianca: "alta", arquivo: "src/b.js", linha: 1, impacto: "i", recomendacao: "r", referencia: "https://example.com" },
  ],
  estatisticas: { arquivosAnalisados: 2, bytesAnalisados: 100, arquivosIgnorados: 0, achadosOmitidos: 0 },
  aviso: "aviso",
};

afterEach(() => vi.unstubAllGlobals());

describe("RepoGuardApp", () => {
  it("explica o que é lido e o que fica de fora", () => {
    render(<RepoGuardApp />);
    expect(campo()).toBeInTheDocument();
    expect(screen.getByRole("heading", { name: "O que fica de fora" })).toBeInTheDocument();
  });

  it("aceita o endereço sem https:// e mostra erro da API", async () => {
    const fetch = vi.fn().mockResolvedValue(new Response(JSON.stringify({ erro: "Repositório público não encontrado." }), { status: 404 }));
    vi.stubGlobal("fetch", fetch);
    render(<RepoGuardApp />);
    fireEvent.change(campo(), { target: { value: "github.com/dono/inexistente" } });
    fireEvent.click(screen.getByRole("button", { name: "Inspecionar" }));
    expect(await screen.findByRole("alert")).toHaveTextContent("Repositório público não encontrado.");
    expect(JSON.parse(fetch.mock.calls[0]![1].body).url).toBe("https://github.com/dono/inexistente");
  });

  it("agrupa por arquivo e filtra por severidade", async () => {
    vi.stubGlobal("fetch", vi.fn().mockResolvedValue(new Response(JSON.stringify(relatorio), { status: 200 })));
    render(<RepoGuardApp />);
    fireEvent.change(campo(), { target: { value: "dono/repo" } });
    fireEvent.click(screen.getByRole("button", { name: "Inspecionar" }));
    expect(await screen.findByText("GitHub Token exposto")).toBeInTheDocument();
    expect(screen.getByText("src/b.js")).toBeInTheDocument();
    fireEvent.click(screen.getByRole("checkbox", { name: /Crítica/ }));
    expect(screen.queryByText("Execução dinâmica com eval")).not.toBeInTheDocument();
  });
});
