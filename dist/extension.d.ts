export interface Extension {
    /** Where it was loaded from (path to the folder, .crx or .zip). */
    source: string;
    /** Chrome Web Store id when known (from a profile folder or the file name). */
    id?: string;
    name: string;
    version: string;
    manifest: Record<string, any>;
    files: Map<string, Buffer>;
}
export declare function loadExtension(path: string, id?: string): Extension;
/** Chrome tolerates comments in manifest.json, so strip them before parsing. */
export declare function parseJsonLoose(text: string, label: string): any;
/** Default Chrome "User Data" folder for this OS. */
export declare function defaultChromeUserData(): string;
export interface InstalledExtension {
    id: string;
    version: string;
    path: string;
    profile: string;
}
/**
 * Finds installed extensions. Accepts a Chrome "User Data" folder (scans every profile),
 * a single profile folder, or an "Extensions" folder. Picks the newest version of each id.
 */
export declare function findInstalled(root: string): InstalledExtension[];
export declare function compareVersions(a: string, b: string): number;
