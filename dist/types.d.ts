export type Severity = "high" | "medium" | "low";
export interface Finding {
    rule: string;
    severity: Severity;
    title: string;
    detail: string;
    file?: string;
    line?: number;
}
export interface Report {
    source: string;
    id?: string;
    name: string;
    version: string;
    manifestVersion: number;
    score: number;
    rating: Severity;
    permissions: {
        declared: string[];
        optional: string[];
        hosts: string[];
        unused: string[];
    };
    /** Hosts referenced by code that also makes network requests. */
    endpoints: string[];
    findings: Finding[];
    stats: {
        files: number;
        scripts: number;
        bytes: number;
    };
}
export declare const SEVERITY_WEIGHT: Record<Severity, number>;
export declare const SEVERITY_ORDER: Record<Severity, number>;
