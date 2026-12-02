import { type Extension } from "./extension.js";
import type { Severity } from "./types.js";
interface Options {
    paths: string[];
    installed?: string;
    json: boolean;
    summary?: string;
    sarif?: string;
    min: Severity;
    failOn?: Severity;
}
export declare function parseArgs(argv: string[]): Options;
export declare class UsageError extends Error {
}
/** Expands the given paths into individual extensions to scan. */
export declare function collect(o: Options): {
    ext?: Extension;
    source: string;
    error?: string;
}[];
export declare function main(argv: string[]): number;
export {};
