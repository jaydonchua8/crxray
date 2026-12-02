import test from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { readFileSync, cpSync } from "node:fs";
import { join } from "node:path";
import { findInstalled } from "../dist/extension.js";
import { tempDir, writeTree } from "./helpers.js";

const run = (...args) => spawnSync(process.execPath, ["bin/crxray.js", ...args], { encoding: "utf8" });

test("prints help with no arguments", () => {
  const r = run();
  assert.equal(r.status, 0);
  assert.match(r.stdout, /Usage:/);
});

test("rejects unknown options with exit code 2", () => {
  const r = run("--nope", "x");
  assert.equal(r.status, 2);
  assert.match(r.stderr, /unknown option/);
});

test("--fail-on sets the exit code", () => {
  assert.equal(run("test/fixtures/clean", "--fail-on", "low").status, 0);
  assert.equal(run("test/fixtures/remote-code", "--fail-on", "high").status, 1);
});

test("a folder of extensions is scanned as a batch with JSON, Markdown and SARIF output", () => {
  const dir = tempDir();
  const md = join(dir, "report.md");
  const sarifPath = join(dir, "out.sarif");
  const r = run("test/fixtures", "--json", "--summary", md, "--sarif", sarifPath);
  assert.equal(r.status, 0, r.stderr);
  const reports = JSON.parse(r.stdout);
  assert.equal(reports.length, 5);
  assert.match(readFileSync(md, "utf8"), /5 extensions scanned/);
  const s = JSON.parse(readFileSync(sarifPath, "utf8"));
  assert.equal(s.version, "2.1.0");
  assert.ok(s.runs[0].results.some((x) => x.ruleId === "remote-script-tag" && x.level === "error"));
});

test("--installed finds every profile and the newest version of each extension", () => {
  const userData = tempDir();
  const id = "aaaabbbbccccddddeeeeffffgggghhhh";
  const manifest = (v) => ({ manifest_version: 3, name: "Installed", version: v });
  writeTree(userData, {
    [`Default/Extensions/${id}/1.0.0_0/manifest.json`]: manifest("1.0.0"),
    [`Default/Extensions/${id}/1.10.0_0/manifest.json`]: manifest("1.10.0"),
    [`Default/Extensions/${id}/1.9.0_0/manifest.json`]: manifest("1.9.0"),
    [`Profile 1/Extensions/pppppppppppppppppppppppppppppppp/2.0_0/manifest.json`]: manifest("2.0"),
    [`Default/Extensions/Temp/ignored.txt`]: "x",
  });
  const found = findInstalled(userData).sort((a, b) => a.id.localeCompare(b.id));
  assert.deepEqual(found.map((f) => [f.id, f.version, f.profile]), [[id, "1.10.0", "Default"], ["pppppppppppppppppppppppppppppppp", "2.0", "Profile 1"]]);
  const r = run("--installed", userData, "--json");
  assert.equal(r.status, 0, r.stderr);
  const reports = JSON.parse(r.stdout);
  assert.equal(reports.length, 2);
  assert.ok(reports.some((x) => x.id === id && x.version === "1.10.0"));
});

test("a broken extension is skipped with a message instead of stopping the batch", () => {
  const dir = tempDir();
  cpSync("test/fixtures/clean", join(dir, "good"), { recursive: true });
  writeTree(dir, { "bad/manifest.json": "{ not json" });
  const r = run(dir);
  assert.equal(r.status, 0);
  assert.match(r.stderr, /skipped .*bad: manifest.json: invalid JSON/);
  assert.match(r.stdout, /Clean Notes/);
});
