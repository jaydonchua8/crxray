import { readFileSync, readdirSync, statSync, existsSync } from "node:fs";
import { join, basename, extname } from "node:path";
import { homedir, platform } from "node:os";
import { readZip, unwrapCrx, normalizePath } from "./zip.js";

export interface Extension {
  /** Where it was loaded from (path to the folder, .crx or .zip). */
  source: string;
  /** Chrome Web Store id when known (from a profile folder or the file name). */
  id?: string;
  name: string;
  version: string;
  manifest: Record<string, any>;
  files: Map<string, Buffer>;
  /** Scripts too large to analyse, as path to size in bytes. Their contents are not loaded. */
  skipped?: Map<string, number>;
}

const MAX_FILE_BYTES = 8 * 1024 * 1024;
const ID_RE = /^[a-p]{32}$/;
export const SCRIPT_EXT = /\.(m?js|cjs)$/i;
export const MAX_SCRIPT_BYTES = 6 * 1024 * 1024;

export function loadExtension(path: string, id?: string): Extension {
  const st = statSync(path);
  const skipped = new Map<string, number>();
  const files = st.isDirectory()
    ? readDir(path, skipped)
    : readZip(unwrapCrx(readFileSync(path)), { match: SCRIPT_EXT, maxBytes: MAX_SCRIPT_BYTES, skipped });
  const raw = files.get("manifest.json");
  if (!raw) throw new Error(`${path}: no manifest.json found`);
  const manifest = parseJsonLoose(raw.toString("utf8"), "manifest.json");
  const guessedId = id ?? (ID_RE.test(basename(path, extname(path))) ? basename(path, extname(path)) : undefined);
  return {
    source: path,
    id: guessedId,
    name: localize(String(manifest.name ?? "(unnamed)"), manifest, files),
    version: String(manifest.version ?? "?"),
    manifest,
    files,
    skipped,
  };
}

function readDir(root: string, skipped: Map<string, number>): Map<string, Buffer> {
  const files = new Map<string, Buffer>();
  const walk = (dir: string, rel: string) => {
    for (const entry of readdirSync(dir, { withFileTypes: true })) {
      const full = join(dir, entry.name);
      const r = rel ? `${rel}/${entry.name}` : entry.name;
      if (entry.isDirectory()) { if (entry.name !== "_metadata") walk(full, r); }
      else if (entry.isFile()) {
        const { size } = statSync(full);
        if (SCRIPT_EXT.test(r) && size > MAX_SCRIPT_BYTES) skipped.set(normalizePath(r), size);
        else if (size <= MAX_FILE_BYTES) files.set(normalizePath(r), readFileSync(full));
      }
    }
  };
  walk(root, "");
  return files;
}

/** Chrome tolerates comments in manifest.json, so strip them before parsing. */
export function parseJsonLoose(text: string, label: string): any {
  const stripped = text.replace(/^\ufeff/, "").replace(/("(?:\\.|[^"\\])*")|\/\/[^\n]*|\/\*[\s\S]*?\*\//g, (_m, str) => str ?? "");
  try {
    return JSON.parse(stripped);
  } catch (e) {
    throw new Error(`${label}: invalid JSON (${(e as Error).message})`);
  }
}

/** Resolves "__MSG_appName__" style names from _locales. */
function localize(value: string, manifest: Record<string, any>, files: Map<string, Buffer>): string {
  const m = /^__MSG_(\w+)__$/.exec(value);
  if (!m) return value;
  const locales = [manifest.default_locale, "en", "en_US"].filter(Boolean);
  for (const loc of locales) {
    const buf = files.get(`_locales/${loc}/messages.json`);
    if (!buf) continue;
    try {
      const msgs = parseJsonLoose(buf.toString("utf8"), "messages.json");
      const key = Object.keys(msgs).find((k) => k.toLowerCase() === m[1].toLowerCase());
      if (key && msgs[key]?.message) return String(msgs[key].message);
    } catch { /* fall through */ }
  }
  return value;
}

/** Default Chrome "User Data" folder for this OS. */
export function defaultChromeUserData(): string {
  const home = homedir();
  if (platform() === "darwin") return join(home, "Library/Application Support/Google/Chrome");
  if (platform() === "win32") return join(process.env.LOCALAPPDATA ?? join(home, "AppData/Local"), "Google/Chrome/User Data");
  return join(home, ".config/google-chrome");
}

export interface InstalledExtension { id: string; version: string; path: string; profile: string }

/**
 * Finds installed extensions. Accepts a Chrome "User Data" folder (scans every profile),
 * a single profile folder, or an "Extensions" folder. Picks the newest version of each id.
 */
export function findInstalled(root: string): InstalledExtension[] {
  const extDirs: { dir: string; profile: string }[] = [];
  if (basename(root) === "Extensions") extDirs.push({ dir: root, profile: basename(join(root, "..")) });
  else if (existsSync(join(root, "Extensions"))) extDirs.push({ dir: join(root, "Extensions"), profile: basename(root) });
  else if (existsSync(root)) {
    for (const p of readdirSync(root, { withFileTypes: true })) {
      if (p.isDirectory() && existsSync(join(root, p.name, "Extensions"))) extDirs.push({ dir: join(root, p.name, "Extensions"), profile: p.name });
    }
  }
  const out: InstalledExtension[] = [];
  for (const { dir, profile } of extDirs) {
    for (const idEntry of readdirSync(dir, { withFileTypes: true })) {
      if (!idEntry.isDirectory() || !ID_RE.test(idEntry.name)) continue;
      const versions = readdirSync(join(dir, idEntry.name), { withFileTypes: true })
        .filter((v) => v.isDirectory() && existsSync(join(dir, idEntry.name, v.name, "manifest.json")))
        .map((v) => v.name)
        .sort(compareVersions);
      const latest = versions[versions.length - 1];
      if (latest) out.push({ id: idEntry.name, version: latest.replace(/_\d+$/, ""), path: join(dir, idEntry.name, latest), profile });
    }
  }
  return out;
}

export function compareVersions(a: string, b: string): number {
  const pa = a.split(/[._]/).map(Number);
  const pb = b.split(/[._]/).map(Number);
  for (let i = 0; i < Math.max(pa.length, pb.length); i++) {
    const d = (pa[i] || 0) - (pb[i] || 0);
    if (d) return d;
  }
  return 0;
}
