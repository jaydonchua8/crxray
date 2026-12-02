import type { Report, Severity } from "./types.js";

const LABEL: Record<Severity, string> = { high: "HIGH", medium: "MED ", low: "LOW " };

export function textReport(r: Report, minSeverity: Severity = "low"): string {
  const keep = severityAtLeast(minSeverity);
  const lines: string[] = [];
  lines.push(`${r.name} ${r.version}${r.id ? `  (${r.id})` : ""}`);
  lines.push(`  risk ${r.score}/100 (${r.rating})  ·  MV${r.manifestVersion}  ·  ${r.stats.scripts} scripts, ${r.stats.files} files`);
  if (r.permissions.declared.length) lines.push(`  permissions: ${r.permissions.declared.join(", ")}`);
  if (r.permissions.hosts.length) lines.push(`  hosts: ${r.permissions.hosts.join(", ")}`);
  if (r.endpoints.length) lines.push(`  contacts: ${r.endpoints.slice(0, 12).join(", ")}${r.endpoints.length > 12 ? ` (+${r.endpoints.length - 12} more)` : ""}`);
  const shown = r.findings.filter((f) => keep(f.severity));
  if (!shown.length) lines.push("  no findings");
  for (const f of shown) {
    const where = f.file ? `  [${f.file}${f.line ? `:${f.line}` : ""}]` : "";
    lines.push(`  ${LABEL[f.severity]} ${f.title}${where}`);
    lines.push(`       ${f.detail}`);
  }
  return lines.join("\n");
}

export function markdownSummary(reports: Report[]): string {
  const sorted = [...reports].sort((a, b) => b.score - a.score);
  const count = (r: Report, s: Severity) => r.findings.filter((f) => f.severity === s).length;
  const esc = (s: string) => s.replace(/\|/g, "\\|");
  const out = [
    `# crxray report`,
    ``,
    `${reports.length} extensions scanned. ${reports.filter((r) => r.rating === "high").length} rated high risk, ${reports.filter((r) => r.rating === "medium").length} medium.`,
    ``,
    `| Extension | Version | Risk | High | Med | Low | Top finding |`,
    `|---|---|---|---|---|---|---|`,
  ];
  for (const r of sorted) {
    out.push(`| ${esc(r.name)}${r.id ? `<br><sub>${r.id}</sub>` : ""} | ${esc(r.version)} | ${r.score} (${r.rating}) | ${count(r, "high")} | ${count(r, "medium")} | ${count(r, "low")} | ${esc(r.findings[0]?.title ?? "none")} |`);
  }
  const ruleCounts = new Map<string, { title: string; severity: Severity; n: number }>();
  for (const r of reports) {
    for (const rule of new Set(r.findings.map((f) => f.rule))) {
      const f = r.findings.find((x) => x.rule === rule)!;
      const cur = ruleCounts.get(rule) ?? { title: f.title, severity: f.severity, n: 0 };
      cur.n++;
      ruleCounts.set(rule, cur);
    }
  }
  out.push(``, `## Findings by rule`, ``, `| Rule | Severity | Extensions |`, `|---|---|---|`);
  for (const [rule, v] of [...ruleCounts].sort((a, b) => b[1].n - a[1].n)) out.push(`| \`${rule}\` | ${v.severity} | ${v.n} |`);
  return out.join("\n") + "\n";
}

/** SARIF 2.1.0 output so results can be uploaded to GitHub code scanning. */
export function sarif(reports: Report[]): object {
  const rules = new Map<string, { id: string; shortDescription: { text: string } }>();
  const results: object[] = [];
  for (const r of reports) {
    for (const f of r.findings) {
      if (!rules.has(f.rule)) rules.set(f.rule, { id: f.rule, shortDescription: { text: f.title } });
      results.push({
        ruleId: f.rule,
        level: f.severity === "high" ? "error" : f.severity === "medium" ? "warning" : "note",
        message: { text: `${r.name}: ${f.title}. ${f.detail}` },
        locations: [{
          physicalLocation: {
            artifactLocation: { uri: f.file ?? "manifest.json" },
            ...(f.line ? { region: { startLine: f.line } } : {}),
          },
        }],
      });
    }
  }
  return {
    $schema: "https://json.schemastore.org/sarif-2.1.0.json",
    version: "2.1.0",
    runs: [{ tool: { driver: { name: "crxray", informationUri: "https://github.com/jaydonchua8/crxray", rules: [...rules.values()] } }, results }],
  };
}

export function severityAtLeast(min: Severity): (s: Severity) => boolean {
  const order: Severity[] = ["low", "medium", "high"];
  return (s) => order.indexOf(s) >= order.indexOf(min);
}
