/**
 * A small JavaScript tokenizer. It is not a parser: it only needs to tell code apart from
 * comments, strings, template text and regex literals, so rules never match inside a comment
 * and can read string values reliably, including in minified bundles.
 */
export type TokenType = "ident" | "string" | "template" | "regex" | "number" | "punct";
export interface Token {
    type: TokenType;
    value: string;
    line: number;
}
export declare function tokenize(src: string): Token[];
