import type { Finding } from "../types.js";
export interface FileAnalysis {
    file: string;
    /** Property names accessed (`x.cookies`) and string literals, used to decide which APIs a file touches. */
    props: Set<string>;
    strings: Set<string>;
    hosts: Set<string>;
    hasSink: boolean;
    findings: Finding[];
    /** Kinds of page or user data this file reads. */
    sources: Set<"cookie" | "page-url" | "page-content" | "keystrokes" | "history" | "selection">;
}
export declare function isNonEndpointHost(host: string): boolean;
export declare function safeHost(url: string): string;
export declare function redact(s: string): string;
export declare function findSecrets(text: string, file: string, line?: number): Finding[];
export declare function analyzeScript(file: string, src: string): FileAnalysis;
/** Extracts inline script bodies and remote <script src> URLs from an HTML file. */
export declare function analyzeHtml(file: string, html: string): {
    inline: string[];
    findings: Finding[];
};
