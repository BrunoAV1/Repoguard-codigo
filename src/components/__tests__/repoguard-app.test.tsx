import { fireEvent, render, screen } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";
import { RepoGuardApp } from "../repoguard-app";

describe("RepoGuardApp", () => {
  it("exibe formulário e garantias de privacidade", () => {
    render(<RepoGuardApp />);
    expect(screen.getByLabelText("URL do repositório público")).toBeInTheDocument();
    expect(screen.getByText("Sem cookies")).toBeInTheDocument();
  });
  it("mostra erro seguro retornado pela API", async () => {
    vi.stubGlobal("fetch", vi.fn().mockResolvedValue(new Response(JSON.stringify({ erro: "Repositório público não encontrado." }), { status: 404 })));
    render(<RepoGuardApp />);
    fireEvent.change(screen.getByLabelText("URL do repositório público"), { target: { value: "https://github.com/dono/inexistente" } });
    fireEvent.click(screen.getByRole("button", { name: /analisar repositório/i }));
    expect(await screen.findByRole("alert")).toHaveTextContent("Repositório público não encontrado.");
    vi.unstubAllGlobals();
  });
});
