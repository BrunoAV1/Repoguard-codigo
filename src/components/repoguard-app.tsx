"use client";

import { FormEvent, useMemo, useRef, useState } from "react";
import Link from "next/link";
import type { Achado, Categoria, Relatorio, Severidade, Trecho } from "@/lib/types";

const GITHUB_URL = process.env.NEXT_PUBLIC_GITHUB_URL || "https://github.com/BrunoAV1/Repoguard-codigo";
const COMMITGUARD_URL = "https://github.com/BrunoAV1/commitguard";

const nomeCategoria: Record<Categoria, string> = {
  segredos: "Segredos",
  actions: "GitHub Actions",
  infraestrutura: "Infraestrutura",
  aplicacao: "Código",
  "supply-chain": "Dependências",
  higiene: "Higiene do repositório",
};

const oQueELido: Array<{ id: Categoria; texto: string }> = [
  { id: "segredos", texto: "Chaves de AWS, GitHub, Stripe, Mercado Pago, OpenAI, Discord e outras; senhas atribuídas no código; arquivos como .env e .pem versionados." },
  { id: "actions", texto: "Actions sem fixação por commit, pull_request_target e permissões write-all." },
  { id: "infraestrutura", texto: "Dockerfile rodando como root, Kubernetes privilegiado, Terraform aberto para 0.0.0.0/0." },
  { id: "aplicacao", texto: "eval, execução de comandos, desserialização insegura e HTML sem sanitização em 9 linguagens." },
  { id: "supply-chain", texto: "Dependências em latest ou *, pacotes instalados direto do Git, lockfile ausente." },
  { id: "higiene", texto: "Licença e política de segurança (SECURITY.md)." },
];

const foraDoAlcance = [
  "O código nunca é executado e as dependências não são instaladas. Por isso não há busca de CVEs conhecidas.",
  "Só o branch padrão é lido. Um segredo apagado em commit antigo continua no histórico e não aparece aqui.",
  "Repositórios privados ficam de fora, assim como arquivos binários, arquivos acima de 512 KB e o que passar de 1.500 arquivos.",
  "Regras de padrão erram. Trate cada achado como algo a conferir, não como sentença.",
];

const rotuloConfianca = { alta: "alta", media: "média", baixa: "baixa" } as const;
const rotulo: Record<Severidade, string> = { critica: "Crítica", alta: "Alta", media: "Média", baixa: "Baixa", informativa: "Informativa" };
const ordem: Severidade[] = ["critica", "alta", "media", "baixa", "informativa"];
const faixas = [
  { ate: 30, nome: "Risco crítico" },
  { ate: 55, nome: "Risco alto" },
  { ate: 75, nome: "Atenção necessária" },
  { ate: 90, nome: "Boa" },
  { ate: 101, nome: "Excelente" },
];

function formatarBytes(bytes: number) {
  return new Intl.NumberFormat("pt-BR", { style: "unit", unit: "kilobyte", maximumFractionDigits: 0 }).format(bytes / 1024);
}

function baixarJson(relatorio: Relatorio) {
  const blob = new Blob([JSON.stringify(relatorio, null, 2)], { type: "application/json" });
  const url = URL.createObjectURL(blob);
  const link = document.createElement("a");
  link.href = url;
  link.download = `repoguard-${relatorio.repositorio.proprietario}-${relatorio.repositorio.nome}.json`;
  link.click();
  URL.revokeObjectURL(url);
}

// ---------------------------------------------------------------- componentes

function TrechoCodigo({ trecho, linha, severidade }: { trecho: Trecho; linha: number; severidade: Severidade }) {
  return (
    <pre className="trecho" tabIndex={0} aria-label={`Trecho do arquivo, linhas ${trecho.inicio} a ${trecho.inicio + trecho.linhas.length - 1}`}>
      <code>
        {trecho.linhas.map((texto, i) => {
          const numero = trecho.inicio + i;
          const marcada = numero === linha;
          return (
            <span key={numero} className={marcada ? `l marcada ${severidade}` : "l"} aria-current={marcada ? "true" : undefined}>
              <span className="n" aria-hidden="true">{numero}</span>
              <span className="t">{texto || " "}</span>
            </span>
          );
        })}
      </code>
    </pre>
  );
}

function CartaoAchado({ achado }: { achado: Achado }) {
  const onde = achado.linha > 0 ? `linha ${achado.linha}` : achado.arquivo === "(repositório)" ? "" : "arquivo inteiro";
  return (
    <article className={`achado ${achado.severidade}`}>
      <header>
        <h4>{achado.titulo}</h4>
        <p className="achado-meta">
          <span className={`sev ${achado.severidade}`}>{rotulo[achado.severidade]}</span>
          {onde && <span>{onde}</span>}
          <span>confiança {rotuloConfianca[achado.confianca]}</span>
        </p>
      </header>
      {achado.trecho && <TrechoCodigo trecho={achado.trecho} linha={achado.linha} severidade={achado.severidade} />}
      <dl>
        <dt>Por que importa</dt><dd>{achado.impacto}</dd>
        <dt>O que fazer</dt><dd>{achado.recomendacao}</dd>
      </dl>
      <a className="ref" href={achado.referencia} target="_blank" rel="noreferrer">Ler a referência</a>
    </article>
  );
}

function Medidor({ score, classificacao }: { score: number; classificacao: string }) {
  return (
    <figure className="medidor" aria-label={`Nota ${score} de 100: ${classificacao}`}>
      <div className="medidor-nota"><strong>{score}</strong><span>de 100</span></div>
      <div className="medidor-escala" aria-hidden="true">
        {faixas.map((f, i) => {
          const de = i === 0 ? 0 : faixas[i - 1]!.ate;
          const ativa = score >= de && score < f.ate;
          return <span key={f.nome} className={ativa ? "faixa ativa" : "faixa"} style={{ flexGrow: Math.min(f.ate, 100) - de }}>{f.nome}</span>;
        })}
        <i className="ponteiro" style={{ left: `${score}%` }} />
      </div>
    </figure>
  );
}

// ---------------------------------------------------------------- relatório

function RelatorioView({ relatorio, aoReiniciar }: { relatorio: Relatorio; aoReiniciar: () => void }) {
  const [severidades, setSeveridades] = useState<Set<Severidade>>(new Set());
  const [categoria, setCategoria] = useState<Categoria | "todas">("todas");

  const contagem = useMemo(() => {
    const c = Object.fromEntries(ordem.map((s) => [s, 0])) as Record<Severidade, number>;
    for (const a of relatorio.achados) c[a.severidade] += 1;
    return c;
  }, [relatorio]);

  const grupos = useMemo(() => {
    const filtrados = relatorio.achados.filter((a) => (severidades.size === 0 || severidades.has(a.severidade)) && (categoria === "todas" || a.categoria === categoria));
    const mapa = new Map<string, Achado[]>();
    for (const a of filtrados) mapa.set(a.arquivo, [...(mapa.get(a.arquivo) ?? []), a]);
    return [...mapa.entries()];
  }, [relatorio, severidades, categoria]);

  const alternar = (s: Severidade) => setSeveridades((atual) => {
    const novo = new Set(atual);
    if (novo.has(s)) novo.delete(s); else novo.add(s);
    return novo;
  });

  const { repositorio: repo, estatisticas: est } = relatorio;
  const total = grupos.reduce((n, [, itens]) => n + itens.length, 0);

  return (
    <main className="relatorio" id="relatorio" tabIndex={-1}>
      <section className="ficha">
        <p className="ficha-repo">
          <a href={repo.url} target="_blank" rel="noreferrer">{repo.proprietario}/<b>{repo.nome}</b></a>
        </p>
        <p className="ficha-dados">
          Branch <code>{repo.referencia}</code>, {est.arquivosAnalisados} arquivos lidos ({formatarBytes(est.bytesAnalisados)}), {est.arquivosIgnorados} ignorados.
          {est.achadosOmitidos > 0 && ` ${est.achadosOmitidos} ocorrências repetidas foram omitidas para o relatório não virar uma lista infinita.`}
        </p>
        <Medidor score={relatorio.score} classificacao={relatorio.classificacao} />
        <div className="ficha-acoes">
          <button type="button" className="botao" onClick={aoReiniciar}>Inspecionar outro</button>
          <button type="button" className="botao secundario" onClick={() => baixarJson(relatorio)}>Baixar JSON</button>
        </div>
      </section>

      {relatorio.achados.length === 0 ? (
        <section className="vazio">
          <h2>Nada encontrado pelas regras atuais.</h2>
          <p>Isso não garante que o repositório seja seguro. Confira a lista do que fica de fora da análise na página inicial.</p>
        </section>
      ) : (
        <div className="relatorio-corpo">
          <aside className="filtros" aria-label="Filtros">
            <fieldset>
              <legend>Severidade</legend>
              {ordem.filter((s) => contagem[s] > 0).map((s) => (
                <label key={s} className={`chip ${s}`}>
                  <input type="checkbox" checked={severidades.has(s)} onChange={() => alternar(s)} />
                  <span>{rotulo[s]}</span><b>{contagem[s]}</b>
                </label>
              ))}
            </fieldset>
            <label className="campo-select">
              <span>Categoria</span>
              <select value={categoria} onChange={(e) => setCategoria(e.target.value as Categoria | "todas")}>
                <option value="todas">Todas ({relatorio.achados.length})</option>
                {(Object.keys(nomeCategoria) as Categoria[]).filter((c) => relatorio.resumo[c] > 0).map((c) => (
                  <option key={c} value={c}>{nomeCategoria[c]} ({relatorio.resumo[c]})</option>
                ))}
              </select>
            </label>
          </aside>

          <section className="arquivos" aria-live="polite" aria-label={`${total} achados`}>
            {grupos.length === 0 && <p className="sem-filtro">Nenhum achado com esses filtros.</p>}
            {grupos.map(([arquivo, itens]) => (
              <section key={arquivo} className="arquivo">
                <h3>{arquivo === "(repositório)" ? "Repositório como um todo" : <code>{arquivo}</code>}<span>{itens.length}</span></h3>
                {itens.map((a) => <CartaoAchado key={a.id} achado={a} />)}
              </section>
            ))}
          </section>
        </div>
      )}
      <p className="aviso">{relatorio.aviso}</p>
    </main>
  );
}

// ---------------------------------------------------------------- página inicial

const exemplo: Achado = {
  id: "exemplo", regra: "secret-generic", titulo: "Senha escrita direto no código", categoria: "segredos", severidade: "alta", confianca: "media",
  arquivo: "src/config/banco.ts", linha: 14, coluna: 13,
  trecho: { inicio: 12, linhas: ["export const banco = {", "  host: process.env.DB_HOST,", '  password: "Tr0u*****&3",', "};"] },
  impacto: "Qualquer pessoa com acesso ao repositório, ou ao histórico dele, consegue usar essa credencial.",
  recomendacao: "Mova o valor para variável de ambiente e troque a senha no banco. Apagar a linha não basta.",
  referencia: "https://docs.github.com/pt/authentication/keeping-your-account-and-data-secure/removing-sensitive-data-from-a-repository",
};

export function RepoGuardApp({ catalogo }: { catalogo?: Record<Categoria, number> }) {
  const [url, setUrl] = useState("");
  const [carregando, setCarregando] = useState(false);
  const [erro, setErro] = useState("");
  const [relatorio, setRelatorio] = useState<Relatorio | null>(null);
  const inputRef = useRef<HTMLInputElement>(null);

  async function inspecionar(event: FormEvent) {
    event.preventDefault();
    setErro("");
    setCarregando(true);
    try {
      const alvo = /^https?:\/\//i.test(url.trim()) ? url.trim() : `https://github.com/${url.trim().replace(/^github\.com\//i, "")}`;
      const response = await fetch("/api/scan", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ url: alvo }) });
      const data: unknown = await response.json();
      if (!response.ok) throw new Error(typeof data === "object" && data && "erro" in data && typeof data.erro === "string" ? data.erro : "A inspeção não terminou. Tente de novo em instantes.");
      setRelatorio(data as Relatorio);
      window.setTimeout(() => document.getElementById("relatorio")?.focus(), 0);
    } catch (e) {
      setErro(e instanceof Error ? e.message : "A inspeção não terminou. Tente de novo em instantes.");
    } finally {
      setCarregando(false);
    }
  }

  function reiniciar() {
    setRelatorio(null);
    setErro("");
    window.setTimeout(() => inputRef.current?.focus(), 0);
  }

  return (
    <div className="pagina">
      <header className="topo">
        <Link href="/" className="marca" onClick={(e) => { if (relatorio) { e.preventDefault(); reiniciar(); } }}>RepoGuard</Link>
        <nav aria-label="Links">
          <a href={COMMITGUARD_URL} target="_blank" rel="noreferrer">CommitGuard</a>
          <a href={GITHUB_URL} target="_blank" rel="noreferrer">Código-fonte</a>
        </nav>
      </header>

      {relatorio ? <RelatorioView relatorio={relatorio} aoReiniciar={reiniciar} /> : (
        <main>
          <section className="abertura">
            <h1>Cole um repositório público e veja a linha de cada problema.</h1>
            <p className="lead">Segredos expostos, workflows frágeis, contêineres rodando como root e código inseguro, cada um com o trecho, o motivo e a correção.</p>

            <form className="inspecao" onSubmit={inspecionar} noValidate>
              <label htmlFor="repo-url">Endereço do repositório no GitHub</label>
              <div className={erro ? "linha-url invalida" : "linha-url"}>
                <input
                  ref={inputRef} id="repo-url" type="text" inputMode="url" autoComplete="off" spellCheck={false}
                  value={url} onChange={(e) => setUrl(e.target.value)} placeholder="github.com/dono/repositorio"
                  required maxLength={300} aria-invalid={erro ? true : undefined} aria-describedby={erro ? "erro-url" : "ajuda-url"}
                />
                <button type="submit" className="botao" disabled={carregando}>{carregando ? "Inspecionando…" : "Inspecionar"}</button>
              </div>
              {erro
                ? <p className="erro" id="erro-url" role="alert">{erro}</p>
                : <p className="ajuda" id="ajuda-url">{carregando ? "Baixando o branch padrão e lendo os arquivos. Repositórios grandes levam até meio minuto." : "Só repositórios públicos. O código é lido em memória e descartado quando o relatório sai."}</p>}
            </form>
          </section>

          <section className="demonstracao" aria-label="Exemplo de achado">
            <p className="legenda">Um achado é assim:</p>
            <div className="arquivo">
              <h3><code>{exemplo.arquivo}</code></h3>
              <CartaoAchado achado={exemplo} />
            </div>
          </section>

          <section className="escopo">
            <div>
              <h2>O que é lido</h2>
              <ul className="lista-lida">
                {oQueELido.map((item) => (
                  <li key={item.id}>
                    <h3>{nomeCategoria[item.id]}{catalogo && <span>{catalogo[item.id]} {catalogo[item.id] === 1 ? "regra" : "regras"}</span>}</h3>
                    <p>{item.texto}</p>
                  </li>
                ))}
              </ul>
            </div>
            <div>
              <h2>O que fica de fora</h2>
              <ul className="lista-fora">{foraDoAlcance.map((t) => <li key={t}>{t}</li>)}</ul>
              <div className="ponte">
                <h3>Antes do commit</h3>
                <p>As regras de segredo daqui são as mesmas do <a href={COMMITGUARD_URL} target="_blank" rel="noreferrer">CommitGuard</a>, um hook que roda no seu computador e barra a chave antes que ela entre no histórico.</p>
              </div>
            </div>
          </section>
        </main>
      )}

      <footer className="rodape">
        <p>RepoGuard é um projeto de estudo de Bruno A. Vasconcellos. Não guarda nada, não usa cookies e não substitui uma auditoria.</p>
      </footer>
    </div>
  );
}
