import type { Finding } from "../types.js";
export declare const BROAD_HOSTS: Set<string>;
export declare function isBroadHost(pattern: string): boolean;
export interface ManifestFacts {
    manifestVersion: number;
    permissions: string[];
    optional: string[];
    hosts: string[];
    contentScripts: {
        matches: string[];
        js: string[];
        allFrames: boolean;
    }[];
}
export declare function manifestFacts(m: Record<string, any>): ManifestFacts;
export declare function manifestRules(m: Record<string, any>, f: ManifestFacts): Finding[];
