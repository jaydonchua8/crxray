import type { Report, Severity } from "./types.js";
export declare function textReport(r: Report, minSeverity?: Severity): string;
export declare function markdownSummary(reports: Report[]): string;
/** SARIF 2.1.0 output so results can be uploaded to GitHub code scanning. */
export declare function sarif(reports: Report[]): object;
export declare function severityAtLeast(min: Severity): (s: Severity) => boolean;
