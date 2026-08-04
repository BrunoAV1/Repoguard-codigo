export type Severidade = "critica" | "alta" | "media" | "baixa" | "informativa";
export type Confianca = "alta" | "media" | "baixa";
export type Categoria = "segredos" | "actions" | "infraestrutura" | "aplicacao" | "supply-chain" | "higiene";

export interface ArquivoAnalisado {
  caminho: string;
  conteudo: string;
  tamanho: number;
}

export interface Achado {
  id: string;
  regra: string;
  titulo: string;
  categoria: Categoria;
  severidade: Severidade;
  confianca: Confianca;
  arquivo: string;
  linha: number;
  impacto: string;
  recomendacao: string;
  referencia: string;
}

export interface Relatorio {
  versao: "1.0";
  repositorio: { proprietario: string; nome: string; url: string; referencia: string };
  geradoEm: string;
  score: number;
  classificacao: string;
  resumo: Record<Categoria, number>;
  achados: Achado[];
  estatisticas: { arquivosAnalisados: number; bytesAnalisados: number; arquivosIgnorados: number };
  aviso: string;
}
