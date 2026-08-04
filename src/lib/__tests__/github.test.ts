import { describe, expect, it } from "vitest";
import { parseGitHubUrl } from "../github";

describe("parseGitHubUrl", () => {
  it("aceita uma URL canônica e remove .git", () => {
    expect(parseGitHubUrl("https://github.com/openai/openai-node.git")).toEqual({ proprietario: "openai", nome: "openai-node", url: "https://github.com/openai/openai-node" });
  });
  it.each(["http://github.com/a/b", "https://github.com/a/b/issues", "https://github.com.evil.test/a/b", "https://user@github.com/a/b", "https://github.com/a%2Fb/c"])("rejeita URL insegura: %s", (url) => expect(() => parseGitHubUrl(url)).toThrow());
});
