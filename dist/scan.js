import { manifestFacts, manifestRules, isBroadHost } from "./rules/manifest.js";
import { analyzeScript, analyzeHtml, findSecrets } from "./rules/code.js";
import { unusedPermissions, SENSITIVE } from "./rules/permissions.js";
import { SEVERITY_ORDER, SEVERITY_WEIGHT } from "./types.js";
const SCRIPT_EXT = /\.(m?js|cjs)$/i;
const MAX_SCRIPT_BYTES = 6 * 1024 * 1024;
export function scan(ext) {
    const facts = manifestFacts(ext.manifest);
    const findings = manifestRules(ext.manifest, facts);
    const analyses = [];
    let bytes = 0;
    for (const [path, buf] of ext.files) {
        bytes += buf.length;
        if (path.startsWith("_metadata/"))
            continue;
        if (SCRIPT_EXT.test(path) && buf.length <= MAX_SCRIPT_BYTES) {
            analyses.push(analyzeScript(path, buf.toString("utf8")));
        }
        else if (/\.html?$/i.test(path)) {
            const html = analyzeHtml(path, buf.toString("utf8"));
            findings.push(...html.findings);
            html.inline.forEach((code, k) => analyses.push(analyzeScript(`${path}#inline${k + 1}`, code)));
        }
        else if (/\.(json|env|txt|cfg|ini|ya?ml)$/i.test(path) && path !== "manifest.json" && !path.startsWith("_locales/") && buf.length < 2_000_000) {
            findings.push(...findSecrets(buf.toString("utf8"), path));
        }
    }
    for (const a of analyses)
        findings.push(...a.findings);
    // Permissions declared but never touched by any script.
    const names = new Set();
    for (const a of analyses) {
        a.props.forEach((p) => names.add(p));
        a.strings.forEach((s) => names.add(s));
    }
    let unused = unusedPermissions(facts.permissions, names);
    if (ext.manifest.declarative_net_request)
        unused = unused.filter((p) => !p.startsWith("declarativeNetRequest"));
    for (const p of unused.filter((p) => SENSITIVE.has(p))) {
        findings.push({
            rule: "unused-sensitive-permission", severity: "medium", title: `Requests ${p} but never uses it`,
            detail: `No script references the ${p} API. Unused sensitive permissions widen what a compromised update could do.`, file: "manifest.json",
        });
    }
    const minorUnused = unused.filter((p) => !SENSITIVE.has(p));
    if (minorUnused.length) {
        findings.push({
            rule: "unused-permission", severity: "low", title: "Requests permissions it does not use",
            detail: `No script references: ${minorUnused.join(", ")}.`, file: "manifest.json",
        });
    }
    // Data flows: a script that reads page or user data and sends requests to outside hosts.
    const contentScriptFiles = new Set(facts.contentScripts.filter((cs) => cs.matches.some(isBroadHost)).flatMap((cs) => cs.js));
    for (const a of analyses) {
        if (!a.sources.size || !a.hasSink || !a.hosts.size)
            continue;
        const kinds = [...a.sources].map((k) => SOURCE_LABEL[k]);
        const hosts = [...a.hosts].slice(0, 5).join(", ");
        const severe = a.sources.has("cookie") || a.sources.has("history") || (a.sources.has("keystrokes") && contentScriptFiles.has(a.file));
        findings.push({
            rule: "page-data-to-network", severity: severe ? "high" : "medium",
            title: severe ? `Reads ${listJoin(kinds)} and sends requests to outside servers` : "Reads page data and sends requests to outside servers",
            detail: `${a.file} reads ${listJoin(kinds)} and makes network requests to ${hosts}. Review whether that data leaves the browser.`,
            file: a.file,
        });
    }
    const endpoints = new Set();
    for (const a of analyses)
        if (a.hasSink)
            a.hosts.forEach((h) => endpoints.add(h));
    findings.sort((x, y) => SEVERITY_ORDER[x.severity] - SEVERITY_ORDER[y.severity] || x.rule.localeCompare(y.rule));
    const score = Math.min(100, findings.reduce((s, f) => s + SEVERITY_WEIGHT[f.severity], 0));
    return {
        source: ext.source,
        id: ext.id,
        name: ext.name,
        version: ext.version,
        manifestVersion: facts.manifestVersion,
        score,
        rating: findings.some((f) => f.severity === "high") ? "high" : rate(score),
        permissions: { declared: facts.permissions, optional: facts.optional, hosts: facts.hosts, unused },
        endpoints: [...endpoints].sort(),
        findings,
        stats: { files: ext.files.size, scripts: analyses.length, bytes },
    };
}
const SOURCE_LABEL = {
    cookie: "cookies", "page-url": "the page URL", "page-content": "page content", keystrokes: "keystrokes",
    history: "browsing history", selection: "selected text",
};
function listJoin(xs) {
    return xs.length <= 1 ? xs.join("") : `${xs.slice(0, -1).join(", ")} and ${xs[xs.length - 1]}`;
}
export function rate(score) {
    if (score >= 40)
        return "high";
    if (score >= 15)
        return "medium";
    return "low";
}
