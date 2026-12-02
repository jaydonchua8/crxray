export const BROAD_HOSTS = new Set([
    "<all_urls>", "*://*/*", "http://*/*", "https://*/*", "*://*/", "http://*/", "https://*/", "file:///*",
]);
export function isBroadHost(pattern) {
    if (BROAD_HOSTS.has(pattern))
        return true;
    const m = /^(\*|https?|wss?):\/\/([^/]*)\//.exec(pattern);
    return !!m && (m[2] === "*" || m[2] === "*.*");
}
export function manifestFacts(m) {
    const mv = Number(m.manifest_version ?? 2);
    const rawPerms = (Array.isArray(m.permissions) ? m.permissions : []).filter((p) => typeof p === "string");
    const isHost = (p) => p === "<all_urls>" || p.includes("://");
    const permissions = rawPerms.filter((p) => !isHost(p));
    const hosts = [...rawPerms.filter(isHost), ...(Array.isArray(m.host_permissions) ? m.host_permissions : [])];
    const optional = (Array.isArray(m.optional_permissions) ? m.optional_permissions : [])
        .concat(Array.isArray(m.optional_host_permissions) ? m.optional_host_permissions : [])
        .filter((p) => typeof p === "string");
    const contentScripts = (Array.isArray(m.content_scripts) ? m.content_scripts : []).map((cs) => ({
        matches: Array.isArray(cs?.matches) ? cs.matches.map(String) : [],
        js: Array.isArray(cs?.js) ? cs.js.map(String) : [],
        allFrames: !!cs?.all_frames,
    }));
    return { manifestVersion: mv, permissions: unique(permissions), optional: unique(optional), hosts: unique(hosts), contentScripts };
}
export function manifestRules(m, f) {
    const out = [];
    const has = (p) => f.permissions.includes(p);
    const broadHosts = f.hosts.filter(isBroadHost);
    const broadScripts = f.contentScripts.filter((cs) => cs.matches.some(isBroadHost));
    if (broadHosts.length) {
        out.push({
            rule: "broad-host-access", severity: "medium",
            title: "Can read and change data on every website",
            detail: `Host permissions include ${broadHosts.join(", ")}.`, file: "manifest.json",
        });
    }
    if (broadScripts.length) {
        const frames = broadScripts.some((cs) => cs.allFrames) ? " in every frame" : "";
        out.push({
            rule: "content-script-everywhere", severity: "medium",
            title: "Injects scripts into every page",
            detail: `Content scripts (${broadScripts.flatMap((cs) => cs.js).join(", ") || "css only"}) run on all sites${frames}.`,
            file: "manifest.json",
        });
    }
    const anyBroad = broadHosts.length > 0 || broadScripts.length > 0;
    if (has("cookies") && anyBroad) {
        out.push({
            rule: "cookies-all-sites", severity: "high",
            title: "Can read cookies for every website",
            detail: "The cookies permission combined with access to all sites exposes session cookies, which can be used to take over logged-in accounts.",
            file: "manifest.json",
        });
    }
    if (has("webRequest") && anyBroad) {
        out.push({
            rule: "observe-all-traffic", severity: has("webRequestBlocking") ? "high" : "medium",
            title: has("webRequestBlocking") ? "Can intercept and modify all web traffic" : "Can observe all web traffic",
            detail: "webRequest with access to all sites sees every request URL and header the browser sends.",
            file: "manifest.json",
        });
    }
    if (has("debugger")) {
        out.push({
            rule: "debugger", severity: "high", title: "Can attach the Chrome debugger to tabs",
            detail: "The debugger permission gives full control of pages, including reading and changing anything on them and their network traffic.",
            file: "manifest.json",
        });
    }
    const sensitive = {
        nativeMessaging: "Can talk to native programs installed on the computer",
        management: "Can list, enable and disable other extensions",
        proxy: "Can route browser traffic through a proxy",
        history: "Can read full browsing history",
        tabCapture: "Can capture what is shown in tabs",
        desktopCapture: "Can capture the screen",
        privacy: "Can change browser privacy settings",
        contentSettings: "Can change per-site settings such as camera and microphone",
    };
    for (const [perm, title] of Object.entries(sensitive)) {
        if (has(perm))
            out.push({ rule: `perm-${perm}`, severity: "medium", title, detail: `Requests the ${perm} permission.`, file: "manifest.json" });
    }
    const ec = m.externally_connectable;
    if (ec && ((Array.isArray(ec.matches) && ec.matches.some(isBroadHost)) || (Array.isArray(ec.ids) && ec.ids.includes("*")))) {
        out.push({
            rule: "externally-connectable-any", severity: "high",
            title: "Any website or extension can message it",
            detail: "externally_connectable accepts messages from all sites or all extensions, so a malicious page can call its privileged handlers.",
            file: "manifest.json",
        });
    }
    const war = Array.isArray(m.web_accessible_resources) ? m.web_accessible_resources : [];
    const warOpen = f.manifestVersion >= 3
        ? war.some((w) => Array.isArray(w?.matches) && w.matches.some(isBroadHost))
        : war.length > 0;
    if (warOpen) {
        out.push({
            rule: "web-accessible-everywhere", severity: "low",
            title: "Files are readable by any website",
            detail: "web_accessible_resources are exposed to all sites, which lets pages detect the extension and fingerprint users.",
            file: "manifest.json",
        });
    }
    if (typeof m.update_url === "string" && !/^https:\/\/clients2\.google\.com\/service\/update2\/crx/.test(m.update_url)) {
        out.push({
            rule: "self-hosted-updates", severity: "medium",
            title: "Updates come from outside the Chrome Web Store",
            detail: `update_url is ${m.update_url}, so new versions skip Web Store review.`, file: "manifest.json",
        });
    }
    if (f.manifestVersion < 3) {
        out.push({
            rule: "manifest-v2", severity: "low", title: "Uses deprecated Manifest V2",
            detail: "Manifest V2 allows remotely hosted code and is no longer supported by Chrome.", file: "manifest.json",
        });
    }
    const csp = typeof m.content_security_policy === "string"
        ? m.content_security_policy
        : typeof m.content_security_policy?.extension_pages === "string" ? m.content_security_policy.extension_pages : "";
    if (csp) {
        if (/'unsafe-eval'/.test(csp)) {
            out.push({ rule: "csp-unsafe-eval", severity: "high", title: "Content Security Policy allows eval", detail: `CSP: ${csp}`, file: "manifest.json" });
        }
        const scriptSrc = /script-src([^;]*)/.exec(csp)?.[1] ?? "";
        const remote = scriptSrc.split(/\s+/).filter((s) => /^(https?:|\*$|http:\/\/|https:\/\/)/.test(s) && !/^https?:\/\/(localhost|127\.0\.0\.1)/.test(s));
        if (remote.length) {
            out.push({ rule: "csp-remote-script", severity: "high", title: "Content Security Policy allows remote scripts", detail: `script-src allows ${remote.join(" ")}`, file: "manifest.json" });
        }
    }
    return out;
}
function unique(xs) {
    return [...new Set(xs)];
}
