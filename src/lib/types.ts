export type Severidade = "critica" | "alta" | "media" | "baixa" | "informativa";
export type Confianca = "alta" | "media" | "baixa";
export type Categoria = "segredos" | "actions" | "infraestrutura" | "aplicacao" | "supply-chain" | "higiene";

export interface ArquivoAnalisado {
  caminho: string;
  conteudo: string;
  tamanho: number;
}

/** Linhas ao redor do achado. Segredos já vêm mascarados — o valor real nunca sai do servidor. */
export interface Trecho {
  inicio: number;
  linhas: string[];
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
  coluna?: number;
  trecho?: Trecho;
  impacto: string;
  recomendacao: string;
  referencia: string;
}

export interface Relatorio {
  versao: "1.1";
  repositorio: { proprietario: string; nome: string; url: string; referencia: string };
  geradoEm: string;
  score: number;
  classificacao: string;
  resumo: Record<Categoria, number>;
  achados: Achado[];
  estatisticas: {
    arquivosAnalisados: number;
    bytesAnalisados: number;
    arquivosIgnorados: number;
    /** Achados descartados porque uma regra bateu o teto de ocorrências. */
    achadosOmitidos: number;
  };
  aviso: string;
}
