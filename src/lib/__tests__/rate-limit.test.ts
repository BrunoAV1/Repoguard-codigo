import { beforeEach, describe, expect, it } from "vitest";
import { limparLimitesParaTeste, verificarLimite } from "../rate-limit";

describe("limite local", () => {
  beforeEach(limparLimitesParaTeste);
  it("aceita cinco solicitações e bloqueia a sexta na janela", () => {
    for (let i = 0; i < 5; i += 1) expect(verificarLimite("127.0.0.1", 1_000 + i)).toBe(true);
    expect(verificarLimite("127.0.0.1", 2_000)).toBe(false);
  });
  it("libera depois de um minuto", () => { for (let i = 0; i < 5; i += 1) verificarLimite("ip", i); expect(verificarLimite("ip", 61_000)).toBe(true); });
});
