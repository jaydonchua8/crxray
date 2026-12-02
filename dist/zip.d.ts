/** Reads every file in a zip archive. Supports stored and deflated entries (all Chrome packages use these). */
export declare function readZip(buf: Buffer): Map<string, Buffer>;
/** Returns the zip payload of a .crx package (CRX2 or CRX3), or the buffer itself if it is already a zip. */
export declare function unwrapCrx(buf: Buffer): Buffer;
export declare function normalizePath(p: string): string;
