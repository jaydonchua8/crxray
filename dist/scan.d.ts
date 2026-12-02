import type { Extension } from "./extension.js";
import { type Report, type Severity } from "./types.js";
export declare function scan(ext: Extension): Report;
export declare function rate(score: number): Severity;
