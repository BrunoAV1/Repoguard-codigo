import { createHash } from "node:crypto";

const janelaMs = 60_000;
const limite = 5;
const acessos = new Map<string, number[]>();

export function verificarLimite(identificador: string, agora = Date.now()): boolean {
  const chave = createHash("sha256").update(identificador).digest("hex").slice(0, 16);
  const recentes = (acessos.get(chave) ?? []).filter((tempo) => agora - tempo < janelaMs);
  if (recentes.length >= limite) { acessos.set(chave, recentes); return false; }
  recentes.push(agora);
  acessos.set(chave, recentes);
  if (acessos.size > 1_000) {
    for (const [item, tempos] of acessos) if (tempos.every((tempo) => agora - tempo >= janelaMs)) acessos.delete(item);
  }
  return true;
}

export function limparLimitesParaTeste() { acessos.clear(); }
