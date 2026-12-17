/**
 * Detecção de segredos usando as regras de regras/segredos.toml, compartilhadas com o CommitGuard.
 *
 * A heurística de atribuições genéricas é um porte de commitguard/scanner.py.
 * Alterações nela devem ser feitas nos dois projetos para manter os resultados iguais.
 */
import dados from "./regras/segredos.json";
import type { Severidade } from "./types";

interface RegraBruta { id: string; name: string; severity: string; regex: string; secret_group?: number; case_insensitive?: boolean; recommendation?: string }
interface ArquivoBruto { id: string; patterns: string[]; except?: string[]; severity: string; recommendation?: string }

const severidade: Record<string, Severidade> = { critical: "critica", high: "alta", medium: "media" };

export interface RegraSegredo {
  id: string; nome: string; severidade: Severidade; padrao: RegExp; grupo: number; recomendacao: string;
}
export interface RegraArquivo {
  id: string; padroes: RegExp[]; excecoes: RegExp[]; severidade: Severidade; recomendacao: string;
}

export const regrasSegredo: RegraSegredo[] = (dados.rule as RegraBruta[]).map((r) => ({
  id: r.id,
  nome: r.name,
  severidade: severidade[r.severity] ?? "alta",
  padrao: new RegExp(r.regex, r.case_insensitive ? "gi" : "g"),
  grupo: r.secret_group ?? 0,
  recomendacao: r.recommendation ?? "",
}));

function globParaRegex(glob: string): RegExp {
  let saida = "";
  for (let i = 0; i < glob.length; i += 1) {
    if (glob.startsWith("**/", i)) { saida += "(?:.*/)?"; i += 2; continue; }
    if (glob.startsWith("**", i)) { saida += ".*"; i += 1; continue; }
    const c = glob[i]!;
    saida += c === "*" ? "[^/]*" : c === "?" ? "[^/]" : c.replace(/[.+^${}()|[\]\\]/g, "\\$&");
  }
  return new RegExp(`^${saida}$`, "i");
}

export const regrasArquivo: RegraArquivo[] = (dados.file as ArquivoBruto[]).map((r) => ({
  id: r.id,
  padroes: r.patterns.map(globParaRegex),
  excecoes: (r.except ?? []).map(globParaRegex),
  severidade: severidade[r.severity] ?? "alta",
  recomendacao: r.recommendation ?? "",
}));

export function arquivoSensivel(caminho: string): RegraArquivo | undefined {
  const nome = caminho.split("/").pop() ?? caminho;
  return regrasArquivo.find((r) => r.padroes.some((p) => p.test(nome)) && !r.excecoes.some((p) => p.test(nome)));
}

// ---------------------------------------------------------------- utilitários (porte do Python)

const generico = dados.generic as {
  enabled: boolean; keywords: string[]; min_length: number; min_entropy: number; password_keywords: string[]; password_min_length: number;
};

const MARCADORES_EXEMPLO = ["example", "exemplo", "placeholder", "dummy"];
const MARCADORES_PLACEHOLDER = [...MARCADORES_EXEMPLO, "changeme", "change_me", "your_", "your-", "seu_", "sua_", "xxxx", "****", "redacted", "<", ">", "fixme", "todo", "insira", "replace"];
const PLACEHOLDER_EXATO = new Set(["password", "senha", "secret", "segredo", "token", "null", "none", "nil", "true", "false", "undefined", "string", "str", "test", "teste"]);
const PLACEHOLDER_REGEX = /^(?:\$\{.*\}|\{\{.*\}\}|%[^%]+%|\$[A-Za-z_]\w*|(.)\1+)$/;
const REFERENCIA_ENV = /(?:process\.env|os\.environ|getenv|System\.getenv|ENV\[)/;
const NOMES_NAO_SECRETOS = new Set(["label", "placeholder", "field", "input", "hint", "name", "type", "regex", "pattern", "length", "len", "min", "max", "policy", "url", "uri", "endpoint", "path", "file", "header", "param", "prefix", "suffix", "message", "msg", "error", "erro", "mensagem", "titulo", "title", "text", "texto", "env", "var"]);
const EXTENSOES_SEM_ASPAS = new Set([".env", ".yml", ".yaml", ".ini", ".cfg", ".conf", ".properties", ".config"]);
const ATRIBUICAO_ASPAS = /(["']?)([A-Za-z_][\w.-]*)\1\s*(?::=|=>|=|:)\s*(["'`])([^"'`\r\n]*)\3/g;
const ATRIBUICAO_SEM_ASPAS = /^\s*(?:export\s+)?([A-Za-z_][\w.-]*)\s*[=:]\s*([^\s"'`#{}[\],]+)\s*(?:#.*)?$/;
export const MARCADOR_IGNORAR = /commitguard\s*:\s*ignore/i;

export function entropia(valor: string): number {
  if (!valor) return 0;
  const contagem = new Map<string, number>();
  for (const c of valor) contagem.set(c, (contagem.get(c) ?? 0) + 1);
  let h = 0;
  for (const n of contagem.values()) { const p = n / valor.length; h -= p * Math.log2(p); }
  return h;
}

function pareceExemplo(valor: string): boolean {
  const v = valor.toLowerCase();
  return PLACEHOLDER_EXATO.has(v) || MARCADORES_EXEMPLO.some((m) => v.includes(m)) || PLACEHOLDER_REGEX.test(valor);
}

function pareceNaoSegredo(valor: string): boolean {
  const v = valor.trim();
  const baixo = v.toLowerCase();
  if (!v || /\s/.test(v) || PLACEHOLDER_EXATO.has(baixo) || MARCADORES_PLACEHOLDER.some((m) => baixo.includes(m))) return true;
  if (PLACEHOLDER_REGEX.test(v) || REFERENCIA_ENV.test(v)) return true;
  if (/^(?:https?:\/\/|\/|\.\/|\.\.\/|~\/)/.test(v)) return true;
  return /^[a-z]+(?:[_\-.][a-z]+)*$/.test(v);
}

function partesDoNome(identificador: string): string[] {
  return identificador.split(/[_.-]+/).flatMap((pedaco) => pedaco.match(/[A-Z]?[a-z0-9]+|[A-Z]+(?![a-z])/g) ?? []).map((p) => p.toLowerCase());
}

export function mascarar(segredo: string): string {
  if (segredo.length <= 8) return segredo.slice(0, 2) + "*".repeat(Math.max(0, segredo.length - 2));
  return `${segredo.slice(0, 4)}${"*".repeat(Math.min(segredo.length - 6, 16))}${segredo.slice(-2)}`;
}

// ---------------------------------------------------------------- detecção

export interface OcorrenciaSegredo {
  regra: string; nome: string; severidade: Severidade; recomendacao: string; generica: boolean;
  inicio: number; fim: number;
}

export function encontrarSegredos(caminho: string, linha: string, respeitarIgnorar = true): OcorrenciaSegredo[] {
  if (respeitarIgnorar && MARCADOR_IGNORAR.test(linha)) return [];
  const achados: OcorrenciaSegredo[] = [];

  for (const regra of regrasSegredo) {
    regra.padrao.lastIndex = 0;
    for (const m of linha.matchAll(regra.padrao)) {
      const valor = m[regra.grupo];
      if (!valor || pareceExemplo(valor)) continue;
      const inicio = (m.index ?? 0) + m[0].indexOf(valor);
      achados.push({ regra: regra.id, nome: regra.nome, severidade: regra.severidade, recomendacao: regra.recomendacao, generica: false, inicio, fim: inicio + valor.length });
    }
  }

  if (!generico.enabled) return achados;
  const candidatos: Array<[string, string, number]> = [];
  for (const m of linha.matchAll(ATRIBUICAO_ASPAS)) {
    const valor = m[4] ?? "";
    candidatos.push([m[2] ?? "", valor, (m.index ?? 0) + m[0].length - valor.length - 1]);
  }
  const nomeArquivo = (caminho.split("/").pop() ?? "").toLowerCase();
  const ext = nomeArquivo.includes(".") ? nomeArquivo.slice(nomeArquivo.lastIndexOf(".")) : "";
  if (EXTENSOES_SEM_ASPAS.has(ext) || nomeArquivo.startsWith(".env")) {
    const m = ATRIBUICAO_SEM_ASPAS.exec(linha);
    if (m?.[1] && m[2]) candidatos.push([m[1], m[2], linha.lastIndexOf(m[2])]);
  }

  for (const [identificador, valor, inicio] of candidatos) {
    if (achados.some((a) => a.inicio < inicio + valor.length && inicio < a.fim)) continue;
    const partes = partesDoNome(identificador);
    if (!partes.length || partes.some((p) => NOMES_NAO_SECRETOS.has(p))) continue;
    const junto = partes.join("");
    const senha = partes.some((p) => generico.password_keywords.includes(p)) || /(?:password|passwd|senha)$/.test(junto);
    const segredo = generico.keywords.some((k) => junto.includes(k.replace(/[_-]/g, "")));
    if (!(senha || segredo) || pareceNaoSegredo(valor)) continue;
    const passa = senha
      ? valor.length >= generico.password_min_length
      : valor.length >= generico.min_length && entropia(valor) >= generico.min_entropy;
    if (passa) {
      achados.push({
        regra: "secret-generic", nome: senha ? "Senha escrita direto no código" : "Segredo escrito direto no código",
        severidade: "alta", generica: true, inicio, fim: inicio + valor.length,
        recomendacao: "Mova o valor para variável de ambiente ou cofre de segredos e troque a credencial.",
      });
    }
  }
  return achados;
}

/** Substitui todo segredo detectado na linha pela versão mascarada. */
export function mascararLinha(caminho: string, linha: string): string {
  // O marcador commitguard:ignore não vale aqui: até um segredo permitido é mascarado no relatório.
  const ocorrencias = encontrarSegredos(caminho, linha, false).sort((a, b) => b.inicio - a.inicio);
  let saida = linha;
  for (const o of ocorrencias) saida = saida.slice(0, o.inicio) + mascarar(saida.slice(o.inicio, o.fim)) + saida.slice(o.fim);
  return saida;
}
