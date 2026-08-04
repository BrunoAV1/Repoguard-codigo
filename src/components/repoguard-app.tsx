"use client";

import { FormEvent, useMemo, useRef, useState } from "react";
import Link from "next/link";
import { AlertTriangle, ArrowDown, Check, ChevronDown, CircleDot, Code2, Download, ExternalLink, FileCode2, GitFork, KeyRound, LoaderCircle, LockKeyhole, ScanLine, ServerCog, ShieldCheck, Sparkles, Workflow } from "lucide-react";
import type { Achado, Categoria, Relatorio, Severidade } from "@/lib/types";

const categorias: Array<{ id: Categoria; nome: string; descricao: string; icone: typeof KeyRound }> = [
  { id: "segredos", nome: "Segredos", descricao: "Tokens, chaves e credenciais", icone: KeyRound },
  { id: "actions", nome: "Automações", descricao: "Permissões e supply chain", icone: Workflow },
  { id: "infraestrutura", nome: "Infraestrutura", descricao: "Docker, Kubernetes e Terraform", icone: ServerCog },
  { id: "aplicacao", nome: "Código", descricao: "Padrões inseguros em 9 linguagens", icone: Code2 },
  { id: "supply-chain", nome: "Dependências", descricao: "Versões e origens de pacotes", icone: FileCode2 },
  { id: "higiene", nome: "Higiene", descricao: "Políticas e práticas do repositório", icone: ShieldCheck },
];

const rotuloSeveridade: Record<Severidade, string> = { critica: "Crítica", alta: "Alta", media: "Média", baixa: "Baixa", informativa: "Informativa" };
const rotuloConfianca = { alta: "Alta", media: "Média", baixa: "Baixa" } as const;

function formatarBytes(bytes: number) { return new Intl.NumberFormat("pt-BR", { style: "unit", unit: "kilobyte", maximumFractionDigits: 1 }).format(bytes / 1024); }

function baixarJson(relatorio: Relatorio) {
  const blob = new Blob([JSON.stringify(relatorio, null, 2)], { type: "application/json" });
  const url = URL.createObjectURL(blob);
  const link = document.createElement("a");
  link.href = url;
  link.download = `repoguard-${relatorio.repositorio.proprietario}-${relatorio.repositorio.nome}.json`;
  link.click();
  URL.revokeObjectURL(url);
}

function Score({ valor }: { valor: number }) {
  const cor = valor >= 75 ? "var(--success)" : valor >= 55 ? "var(--warning)" : "var(--danger)";
  return (
    <div className="score-ring" style={{ background: `conic-gradient(${cor} ${valor * 3.6}deg, #24262a 0deg)` }} aria-label={`Nota ${valor} de 100`}>
      <div><strong>{valor}</strong><span>/100</span></div>
    </div>
  );
}

function CartaoAchado({ achado }: { achado: Achado }) {
  return (
    <details className="finding-card">
      <summary>
        <span className={`severity-dot ${achado.severidade}`} aria-hidden="true" />
        <span className="finding-main"><strong>{achado.titulo}</strong><small>{achado.arquivo}:{achado.linha}</small></span>
        <span className={`severity-label ${achado.severidade}`}>{rotuloSeveridade[achado.severidade]}</span>
        <ChevronDown size={17} className="chevron" aria-hidden="true" />
      </summary>
      <div className="finding-detail">
        <div><span>Impacto</span><p>{achado.impacto}</p></div>
        <div><span>Como corrigir</span><p>{achado.recomendacao}</p></div>
        <div className="finding-meta"><span>Confiança: {rotuloConfianca[achado.confianca]}</span><a href={achado.referencia} target="_blank" rel="noreferrer">Referência técnica <ExternalLink size={13} /></a></div>
      </div>
    </details>
  );
}

function RelatorioView({ relatorio, aoReiniciar }: { relatorio: Relatorio; aoReiniciar: () => void }) {
  const [filtro, setFiltro] = useState<Categoria | "todos">("todos");
  const achados = useMemo(() => filtro === "todos" ? relatorio.achados : relatorio.achados.filter((item) => item.categoria === filtro), [filtro, relatorio]);
  return (
    <main className="report-shell" id="relatorio">
      <div className="report-heading">
        <div><span className="eyebrow"><CircleDot size={14} /> Análise concluída</span><h1>{relatorio.repositorio.proprietario}<span>/</span>{relatorio.repositorio.nome}</h1><p>Referência <code>{relatorio.repositorio.referencia}</code> · {relatorio.estatisticas.arquivosAnalisados} arquivos · {formatarBytes(relatorio.estatisticas.bytesAnalisados)}</p></div>
        <div className="report-actions"><button className="button secondary" onClick={aoReiniciar}>Nova análise</button><button className="button primary compact" onClick={() => baixarJson(relatorio)}><Download size={16} /> Exportar JSON</button></div>
      </div>
      <section className="score-panel" aria-labelledby="visao-geral">
        <Score valor={relatorio.score} />
        <div className="score-copy"><span id="visao-geral">Classificação</span><h2>{relatorio.classificacao}</h2><p>{relatorio.achados.length ? `${relatorio.achados.length} pontos de atenção encontrados pela análise estática.` : "Nenhum problema foi identificado pelas regras atuais."}</p></div>
        <div className="score-stats"><div><strong>{relatorio.achados.filter((a) => a.severidade === "critica" || a.severidade === "alta").length}</strong><span>prioridade alta</span></div><div><strong>{relatorio.estatisticas.arquivosIgnorados}</strong><span>arquivos ignorados</span></div></div>
      </section>
      <div className="report-grid">
        <aside className="filters" aria-label="Filtros por categoria">
          <button className={filtro === "todos" ? "active" : ""} onClick={() => setFiltro("todos")}><span>Todos os achados</span><strong>{relatorio.achados.length}</strong></button>
          {categorias.map((cat) => <button key={cat.id} className={filtro === cat.id ? "active" : ""} onClick={() => setFiltro(cat.id)}><span>{cat.nome}</span><strong>{relatorio.resumo[cat.id]}</strong></button>)}
        </aside>
        <section className="findings" aria-live="polite">
          <div className="findings-heading"><div><h2>Descobertas</h2><p>{achados.length} {achados.length === 1 ? "resultado" : "resultados"} nesta visualização</p></div><span className="legend"><i className="severity-dot critica" /> Crítica <i className="severity-dot alta" /> Alta <i className="severity-dot media" /> Média</span></div>
          {achados.length ? achados.map((achado) => <CartaoAchado key={achado.id} achado={achado} />) : <div className="empty-state"><Check size={28} /><h3>Nenhum achado nesta categoria</h3><p>As regras atuais não identificaram pontos de atenção aqui.</p></div>}
        </section>
      </div>
      <p className="report-notice"><AlertTriangle size={15} /> {relatorio.aviso}</p>
    </main>
  );
}

export function RepoGuardApp() {
  const [url, setUrl] = useState("");
  const [carregando, setCarregando] = useState(false);
  const [erro, setErro] = useState("");
  const [relatorio, setRelatorio] = useState<Relatorio | null>(null);
  const inputRef = useRef<HTMLInputElement>(null);

  async function analisar(event: FormEvent) {
    event.preventDefault(); setErro(""); setCarregando(true);
    try {
      const response = await fetch("/api/scan", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ url }) });
      const data: unknown = await response.json();
      if (!response.ok) throw new Error(typeof data === "object" && data && "erro" in data && typeof data.erro === "string" ? data.erro : "Não foi possível concluir a análise.");
      setRelatorio(data as Relatorio);
      window.setTimeout(() => document.getElementById("relatorio")?.focus(), 0);
    } catch (e) { setErro(e instanceof Error ? e.message : "Não foi possível concluir a análise."); }
    finally { setCarregando(false); }
  }

  function reiniciar() { setRelatorio(null); setUrl(""); setErro(""); window.setTimeout(() => inputRef.current?.focus(), 0); }
  if (relatorio) return <><Cabecalho /><RelatorioView relatorio={relatorio} aoReiniciar={reiniciar} /></>;

  return (
    <div className="site-shell">
      <Cabecalho />
      <main>
        <section className="hero">
          <div className="hero-glow" aria-hidden="true" />
          <div className="hero-copy">
            <span className="eyebrow"><Sparkles size={14} /> Scanner estático e gratuito</span>
            <h1>A segurança começa no seu <em>repositório.</em></h1>
            <p>Descubra segredos expostos, configurações frágeis e padrões de código inseguros antes que se tornem incidentes.</p>
            <form className="scan-form" onSubmit={analisar}>
              <label htmlFor="repo-url">URL do repositório público</label>
              <div className={`input-wrap ${erro ? "invalid" : ""}`}><GitFork size={20} aria-hidden="true" /><input ref={inputRef} id="repo-url" type="url" inputMode="url" autoComplete="url" value={url} onChange={(e) => setUrl(e.target.value)} placeholder="https://github.com/proprietario/repositorio" required maxLength={300} aria-describedby={erro ? "form-error" : "form-help"} /><button type="submit" className="button primary" disabled={carregando}>{carregando ? <><LoaderCircle size={18} className="spin" /> Analisando…</> : <><ScanLine size={18} /> Analisar repositório</>}</button></div>
              {erro ? <p className="form-error" id="form-error" role="alert"><AlertTriangle size={15} />{erro}</p> : <p className="form-help" id="form-help"><LockKeyhole size={14} /> Apenas repositórios públicos. Nenhum conteúdo é armazenado.</p>}
            </form>
            <div className="trust-row"><span><Check size={14} /> Sem cadastro</span><span><Check size={14} /> Sem cookies</span><span><Check size={14} /> Sem execução de código</span></div>
          </div>
          <div className="preview-card" aria-label="Exemplo de visão geral do relatório">
            <div className="preview-top"><span><i /> Visão geral da análise</span><small>exemplo</small></div>
            <div className="preview-score"><div className="mini-score"><strong>82</strong><span>/100</span></div><div><span>Classificação</span><strong>Boa</strong><p>3 pontos de atenção encontrados</p></div></div>
            <div className="preview-findings"><div><i className="severity-dot alta" /><span><strong>Token com escopo amplo</strong><small>.github/workflows/deploy.yml</small></span><b>Alta</b></div><div><i className="severity-dot media" /><span><strong>Imagem sem versão fixa</strong><small>Dockerfile</small></span><b>Média</b></div><div><i className="severity-dot baixa" /><span><strong>Política de segurança ausente</strong><small>Repositório</small></span><b>Baixa</b></div></div>
            <div className="preview-foot"><ShieldCheck size={16} /> Análise somente leitura</div>
          </div>
          <a className="scroll-hint" href="#como-funciona">Entenda a análise <ArrowDown size={14} /></a>
        </section>

        <section className="how" id="como-funciona">
          <div className="section-heading"><span className="eyebrow">Cobertura ampla</span><h2>Uma revisão objetiva, em poucos instantes.</h2><p>O RepoGuard inspeciona arquivos de texto sem instalar dependências nem executar qualquer conteúdo do repositório.</p></div>
          <div className="category-grid">{categorias.map((cat, indice) => { const Icone = cat.icone; return <article key={cat.id}><span className="category-index">0{indice + 1}</span><Icone size={23} /><h3>{cat.nome}</h3><p>{cat.descricao}</p></article>; })}</div>
        </section>

        <section className="privacy">
          <div className="privacy-icon"><LockKeyhole size={25} /></div><div><span className="eyebrow">Privacidade por princípio</span><h2>Seu código passa pela análise. Não fica por aqui.</h2><p>O conteúdo é processado temporariamente em memória e descartado ao fim da solicitação. Não há banco de dados, histórico, conta, cookies ou rastreamento.</p></div>
          <ul><li><Check size={15} /> Somente leitura</li><li><Check size={15} /> Processamento temporário</li><li><Check size={15} /> Relatório local no navegador</li></ul>
        </section>
      </main>
      <Rodape />
    </div>
  );
}

function Cabecalho() { const githubUrl = process.env.NEXT_PUBLIC_GITHUB_URL || "https://github.com/"; return <header className="topbar"><Link href="/" className="brand" aria-label="RepoGuard — página inicial"><span><ShieldCheck size={20} /></span>RepoGuard</Link><nav aria-label="Navegação principal"><Link href="/#como-funciona">Como funciona</Link><a href={githubUrl} target="_blank" rel="noreferrer"><GitFork size={16} /> Projeto no GitHub</a></nav></header>; }
function Rodape() { return <footer><div><Link href="/" className="brand"><span><ShieldCheck size={18} /></span>RepoGuard</Link><p>Segurança automatizada para repositórios públicos.</p></div><p>Resultados automatizados podem conter falsos positivos e não substituem uma auditoria.</p></footer>; }
