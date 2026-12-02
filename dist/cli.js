import { existsSync, readdirSync, statSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { loadExtension, findInstalled, defaultChromeUserData } from "./extension.js";
import { scan } from "./scan.js";
import { textReport, markdownSummary, sarif, severityAtLeast } from "./report.js";
const USAGE = `crxray: static security and privacy scanner for Chrome extensions

Usage:
  crxray <path...>            scan extension folders, .crx or .zip files
                              (a folder without manifest.json is scanned as a batch)
  crxray --installed [dir]    scan the extensions installed in Chrome
                              (default: this user's Chrome "User Data" folder)

Options:
  --json                      print JSON reports
  --summary <file.md>         write a Markdown summary table
  --sarif <file.sarif>        write SARIF for GitHub code scanning
  --min <low|medium|high>     only print findings at or above this severity (default low)
  --fail-on <low|medium|high> exit 1 if any finding is at or above this severity
  -h, --help                  show this help`;
const SEVERITIES = ["low", "medium", "high"];
export function parseArgs(argv) {
    const o = { paths: [], json: false, min: "low" };
    const need = (i, flag) => {
        const v = argv[i];
        if (v === undefined || v.startsWith("--"))
            throw new UsageError(`${flag} needs a value`);
        return v;
    };
    for (let i = 0; i < argv.length; i++) {
        const a = argv[i];
        if (a === "-h" || a === "--help")
            throw new UsageError("");
        else if (a === "--json")
            o.json = true;
        else if (a === "--installed")
            o.installed = argv[i + 1] && !argv[i + 1].startsWith("--") ? argv[++i] : defaultChromeUserData();
        else if (a === "--summary")
            o.summary = need(++i, a);
        else if (a === "--sarif")
            o.sarif = need(++i, a);
        else if (a === "--min" || a === "--fail-on") {
            const v = need(++i, a);
            if (!SEVERITIES.includes(v))
                throw new UsageError(`${a} must be low, medium or high`);
            if (a === "--min")
                o.min = v;
            else
                o.failOn = v;
        }
        else if (a.startsWith("-"))
            throw new UsageError(`unknown option ${a}`);
        else
            o.paths.push(a);
    }
    if (!o.paths.length && !o.installed)
        throw new UsageError("");
    return o;
}
export class UsageError extends Error {
}
/** Expands the given paths into individual extensions to scan. */
export function collect(o) {
    const out = [];
    const tryLoad = (p, id) => {
        try {
            out.push({ ext: loadExtension(p, id), source: p });
        }
        catch (e) {
            out.push({ source: p, error: e.message });
        }
    };
    if (o.installed) {
        if (!existsSync(o.installed))
            throw new UsageError(`Chrome folder not found: ${o.installed}`);
        const found = findInstalled(o.installed);
        if (!found.length)
            throw new UsageError(`No installed extensions found under ${o.installed}`);
        for (const inst of found)
            tryLoad(inst.path, inst.id);
    }
    for (const p of o.paths) {
        if (!existsSync(p)) {
            out.push({ source: p, error: "path not found" });
            continue;
        }
        if (statSync(p).isDirectory() && !existsSync(join(p, "manifest.json"))) {
            const installed = findInstalled(p);
            if (installed.length) {
                installed.forEach((x) => tryLoad(x.path, x.id));
                continue;
            }
            for (const entry of readdirSync(p).sort()) {
                const full = join(p, entry);
                if (/\.(crx|zip)$/i.test(entry) || existsSync(join(full, "manifest.json")))
                    tryLoad(full);
            }
            continue;
        }
        tryLoad(p);
    }
    return out;
}
export function main(argv) {
    let o;
    try {
        o = parseArgs(argv);
    }
    catch (e) {
        const msg = e.message;
        (msg ? console.error : console.log)(msg ? `crxray: ${msg}\n\n${USAGE}` : USAGE);
        return msg ? 2 : 0;
    }
    let items;
    try {
        items = collect(o);
    }
    catch (e) {
        console.error(`crxray: ${e.message}`);
        return 2;
    }
    const reports = [];
    for (const item of items) {
        if (item.error) {
            console.error(`crxray: skipped ${item.source}: ${item.error}`);
            continue;
        }
        reports.push(scan(item.ext));
    }
    if (!reports.length) {
        console.error("crxray: nothing to scan");
        return 2;
    }
    if (o.json)
        console.log(JSON.stringify(reports.length === 1 ? reports[0] : reports, null, 2));
    else {
        const sorted = [...reports].sort((a, b) => b.score - a.score);
        console.log(sorted.map((r) => textReport(r, o.min)).join("\n\n"));
        if (reports.length > 1) {
            const high = reports.filter((r) => r.rating === "high").length;
            console.log(`\n${reports.length} extensions scanned: ${high} high risk, ${reports.filter((r) => r.rating === "medium").length} medium, ${reports.filter((r) => r.rating === "low").length} low.`);
        }
    }
    if (o.summary)
        writeFileSync(o.summary, markdownSummary(reports));
    if (o.sarif)
        writeFileSync(o.sarif, JSON.stringify(sarif(reports), null, 2));
    if (o.failOn) {
        const atLeast = severityAtLeast(o.failOn);
        if (reports.some((r) => r.findings.some((f) => atLeast(f.severity))))
            return 1;
    }
    return 0;
}
