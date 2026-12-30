import { tokenize, type Token } from "../js.js";
import type { Finding } from "../types.js";

export interface FileAnalysis {
  file: string;
  /** Property names accessed (`x.cookies`) and string literals, used to decide which APIs a file touches. */
  props: Set<string>;
  strings: Set<string>;
  hosts: Set<string>;
  hasSink: boolean;
  findings: Finding[];
  /** Kinds of page or user data this file reads. */
  sources: Set<"cookie" | "page-url" | "page-content" | "keystrokes" | "history" | "selection">;
}

const URL_RE = /\b(?:https?|wss?):\/\/([a-z0-9-]+(?:\.[a-z0-9-]+)*\.[a-z]{2,}|\d{1,3}(?:\.\d{1,3}){3})(?::\d+)?/gi;

/** Hosts that show up in bundled libraries as documentation, schema or license links, not as endpoints. */
const NON_ENDPOINT_HOSTS = [
  "w3.org", "www.w3.org", "schema.org", "json-schema.org", "purl.org", "ns.adobe.com", "example.com", "example.org",
  "reactjs.org", "react.dev", "fb.me", "developer.mozilla.org", "developer.chrome.com", "developers.google.com",
  "opensource.org", "apache.org", "www.apache.org", "mozilla.org", "creativecommons.org", "feross.org", "lodash.com",
  "momentjs.com", "jquery.com", "jquery.org", "vuejs.org", "angular.io", "svelte.dev", "mui.com", "tailwindcss.com",
  "npms.io", "npmjs.com", "www.npmjs.com", "nodejs.org", "tc39.es", "whatwg.org", "ecma-international.org",
  "chrome.google.com", "chromewebstore.google.com", "support.google.com", "goo.gl", "bit.ly", "github.com",
  "raw.githubusercontent.com", "stackoverflow.com", "wikipedia.org", "en.wikipedia.org", "localhost", "127.0.0.1",
  "polyfill.io", "babeljs.io", "webpack.js.org", "redux.js.org", "mths.be", "git.io", "sentry.io", "github.io",
  "xfa.org", "openxmlformats.org", "foo.bar", "foo.com", "test.com", "adobe.com",
];

/** XML namespace hosts (schemas.microsoft.com, ns.adobe.com, ...) are identifiers, not servers. */
const NAMESPACE_HOST = /^(schemas?|ns|xmlns|purl)\./;

export function isNonEndpointHost(host: string): boolean {
  const h = host.toLowerCase();
  if (NAMESPACE_HOST.test(h)) return true;
  return NON_ENDPOINT_HOSTS.some((d) => h === d || h.endsWith(`.${d}`));
}

const SECRET_PATTERNS: { rule: string; title: string; re: RegExp; severity: "high" | "medium" }[] = [
  { rule: "secret-aws", title: "AWS access key", re: /\b(AKIA|ASIA)[0-9A-Z]{16}\b/, severity: "high" },
  { rule: "secret-stripe", title: "Stripe live secret key", re: /\b(sk|rk)_live_[0-9a-zA-Z]{20,}\b/, severity: "high" },
  { rule: "secret-github", title: "GitHub token", re: /\b(gh[pousr]_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{60,})\b/, severity: "high" },
  { rule: "secret-slack", title: "Slack token", re: /\bxox[baprs]-[0-9A-Za-z-]{10,}\b/, severity: "high" },
  { rule: "secret-telegram-bot", title: "Telegram bot token", re: /(?<!\d)\d{8,10}:[A-Za-z0-9_-]{35}(?![A-Za-z0-9_-])/, severity: "high" },
  { rule: "secret-openai", title: "OpenAI API key", re: /\bsk-(proj-)?[A-Za-z0-9_-]{20,}T3BlbkFJ[A-Za-z0-9_-]{20,}\b|\bsk-proj-[A-Za-z0-9_-]{40,}\b/, severity: "high" },
  { rule: "secret-anthropic", title: "Anthropic API key", re: /\bsk-ant-[A-Za-z0-9_-]{40,}\b/, severity: "high" },
  { rule: "secret-private-key", title: "Private key", re: /-----BEGIN (RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----/, severity: "high" },
  { rule: "secret-google-api", title: "Google API key", re: /\bAIza[0-9A-Za-z_-]{35}\b/, severity: "medium" },
];

export function safeHost(url: string): string {
  try { return new URL(url).hostname; } catch { return ""; }
}

export function redact(s: string): string {
  return s.length <= 8 ? "****" : `${s.slice(0, 6)}…${"*".repeat(4)}`;
}

export function findSecrets(text: string, file: string, line?: number): Finding[] {
  const out: Finding[] = [];
  for (const p of SECRET_PATTERNS) {
    const m = p.re.exec(text);
    if (m) {
      out.push({
        rule: p.rule, severity: p.severity, title: `Hardcoded ${p.title}`,
        detail: `Found ${redact(m[0])} in the package. Anyone who installs the extension can read it.`,
        file, line,
      });
    }
  }
  return out;
}

const KEY_EVENTS = new Set(["keydown", "keypress", "keyup"]);

/** String arguments to Function() that bundled polyfills (core-js, regenerator, globalThis shims) use harmlessly. */
const BENIGN_FUNCTION_ARGS = [/^return this$/, /^r$/, /^F,a$/];

export function analyzeScript(file: string, src: string): FileAnalysis {
  const tokens = tokenize(src);
  const a: FileAnalysis = {
    file, props: new Set(), strings: new Set(), hosts: new Set(), hasSink: false, findings: [], sources: new Set(),
  };
  const at = (i: number): Token | undefined => tokens[i];
  const isP = (i: number, v: string) => at(i)?.type === "punct" && at(i)?.value === v;
  const isI = (i: number, v: string) => at(i)?.type === "ident" && at(i)?.value === v;
  const remoteScripts: { url: string; line: number }[] = [];
  let createsScript = false;
  let setsSrc = false;
  let codeInjection: number | undefined;
  const seen = new Set<string>();
  const once = (f: Finding) => { if (!seen.has(f.rule)) { seen.add(f.rule); a.findings.push(f); } };

  for (let i = 0; i < tokens.length; i++) {
    const t = tokens[i];
    if (t.type === "ident") {
      const afterDot = isP(i - 1, ".");
      if (afterDot) a.props.add(t.value);
      const called = isP(i + 1, "(");

      if (t.value === "eval" && called && (!afterDot || ["window", "globalThis", "self"].includes(at(i - 2)?.value ?? ""))) {
        once({ rule: "dynamic-eval", severity: "medium", title: "Runs code from strings with eval()", detail: "eval() can execute code that was not reviewed, including code fetched at runtime.", file, line: t.line });
      }
      if (t.value === "Function" && called && !afterDot && !isP(i + 2, ")")
        && !(at(i + 2)?.type === "string" && BENIGN_FUNCTION_ARGS.some((re) => re.test(at(i + 2)!.value)))) {
        once({ rule: "dynamic-function", severity: "medium", title: "Builds functions from strings with Function()", detail: "The Function constructor compiles strings into code, like eval().", file, line: t.line });
      }
      if ((t.value === "setTimeout" || t.value === "setInterval") && called && (at(i + 2)?.type === "string" || (at(i + 2)?.type === "template" && isP(i + 3, ",")))) {
        once({ rule: "string-timer", severity: "medium", title: `Passes a code string to ${t.value}()`, detail: "Timers given a string evaluate it as code.", file, line: t.line });
      }
      if (t.value === "importScripts" && called) {
        for (let k = i + 2; k < Math.min(i + 12, tokens.length) && !isP(k, ")"); k++) {
          const s = at(k);
          if ((s?.type === "string" || s?.type === "template") && /^(https?:)?\/\//i.test(s.value)) {
            once({ rule: "remote-import-scripts", severity: "high", title: "Loads remote code with importScripts()", detail: `Imports ${s.value}, which can change at any time without review.`, file, line: t.line });
          }
        }
      }
      if (t.value === "fetch" && (called || afterDot)) a.hasSink = true;
      if (["XMLHttpRequest", "sendBeacon", "WebSocket", "EventSource", "ajax", "axios"].includes(t.value)) a.hasSink = true;
      if (t.value === "createElement" && /^script$/i.test(at(i + 2)?.value ?? "")) createsScript = true;
      if (t.value === "src" && afterDot && isP(i + 1, "=")) setsSrc = true;
      if (t.value === "executeScript" && afterDot) {
        for (let k = i + 1; k < Math.min(i + 20, tokens.length); k++) {
          if (isI(k, "code") && isP(k + 1, ":")) { codeInjection = t.line; break; }
        }
      }

      // Data sources
      if (t.value === "cookie" && afterDot && isI(i - 2, "document")) a.sources.add("cookie");
      if (t.value === "getAll" && afterDot && isI(i - 2, "cookies")) a.sources.add("cookie");
      if (t.value === "href" && afterDot && isI(i - 2, "location")) a.sources.add("page-url");
      if (["innerText", "innerHTML", "outerHTML", "textContent"].includes(t.value) && afterDot && isI(i - 2, "body")) a.sources.add("page-content");
      if (t.value === "outerHTML" && afterDot && isI(i - 2, "documentElement")) a.sources.add("page-content");
      if (t.value === "getSelection" && called) a.sources.add("selection");
      if (t.value === "search" && afterDot && isI(i - 2, "history") && isI(i - 4, "chrome")) a.sources.add("history");
      if (t.value === "addEventListener" && called && KEY_EVENTS.has(at(i + 2)?.value ?? "")) a.sources.add("keystrokes");
      if (/^onkey(down|press|up)$/.test(t.value) && afterDot && isP(i + 1, "=")) a.sources.add("keystrokes");
      continue;
    }
    if (t.type === "string" || t.type === "template") {
      if (t.value.length < 200) a.strings.add(t.value);
      for (const m of t.value.matchAll(URL_RE)) {
        const host = m[1].toLowerCase();
        if (!isNonEndpointHost(host)) a.hosts.add(host);
      }
      if (/^https?:\/\/[^\s'"]+\.js(\?[^\s'"]*)?$/i.test(t.value) && !isNonEndpointHost(safeHost(t.value))) {
        remoteScripts.push({ url: t.value, line: t.line });
      }
      for (const f of findSecrets(t.value, file, t.line)) once(f);
    }
  }

  if (remoteScripts.length && createsScript && setsSrc) {
    once({
      rule: "remote-script-tag", severity: "high", title: "Injects scripts loaded from a remote server",
      detail: `Creates <script> elements and references ${remoteScripts.slice(0, 3).map((r) => r.url).join(", ")}. That code can change without a new extension version.`,
      file, line: remoteScripts[0].line,
    });
  }
  if (codeInjection !== undefined) {
    once({ rule: "execute-script-code", severity: "medium", title: "Injects code strings into pages", detail: "Calls executeScript with a code string instead of a packaged file.", file, line: codeInjection });
  }
  return a;
}

/** Extracts inline script bodies and remote <script src> URLs from an HTML file. */
export function analyzeHtml(file: string, html: string): { inline: string[]; findings: Finding[] } {
  const inline: string[] = [];
  const findings: Finding[] = [];
  for (const m of html.matchAll(/<script\b([^>]*)>([\s\S]*?)<\/script>/gi)) {
    const attrs = m[1];
    const src = /\bsrc\s*=\s*["']?([^"' >]+)/i.exec(attrs)?.[1];
    if (src && /^(https?:)?\/\//i.test(src) && !isNonEndpointHost(safeHost(src.startsWith("//") ? `https:${src}` : src))) {
      findings.push({
        rule: "remote-script-html", severity: "high", title: "Extension page loads a remote script",
        detail: `${file} includes <script src="${src}">, which runs remote code with the extension's permissions.`, file,
      });
    } else if (!src && m[2].trim()) {
      inline.push(m[2]);
    }
  }
  return { inline, findings };
}
