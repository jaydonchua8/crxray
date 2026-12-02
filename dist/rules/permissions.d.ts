/**
 * Maps permissions to the API names that use them. A permission counts as used if any script
 * accesses one of these names as a property (chrome.cookies, b.cookies) or as a string
 * (chrome["cookies"]), which keeps minified code that aliases `chrome` from looking unused.
 */
export declare const PERMISSION_APIS: Record<string, string[]>;
/** Permissions whose presence is worth calling out when no code uses them. */
export declare const SENSITIVE: Set<string>;
export declare function unusedPermissions(declared: string[], names: Set<string>): string[];
