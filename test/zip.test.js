import test from "node:test";
import assert from "node:assert/strict";
import { readZip, unwrapCrx } from "../dist/zip.js";
import { makeZip, makeCrx2, makeCrx3 } from "./helpers.js";

const files = { "manifest.json": '{"name":"x"}', "js/a.js": "console.log(1)".repeat(50) };

test("reads deflated and stored zips", () => {
  for (const store of [false, true]) {
    const out = readZip(makeZip(files, { store }));
    assert.equal(out.get("manifest.json").toString(), '{"name":"x"}');
    assert.equal(out.get("js/a.js").toString(), files["js/a.js"]);
  }
});

test("unwraps CRX3 and CRX2 headers", () => {
  const zip = makeZip(files);
  assert.ok(unwrapCrx(makeCrx3(zip)).equals(zip));
  assert.ok(unwrapCrx(makeCrx2(zip)).equals(zip));
  assert.ok(unwrapCrx(zip).equals(zip));
});

test("rejects data that is not a zip", () => {
  assert.throws(() => readZip(Buffer.from("not a zip at all, definitely not")), /Not a zip/);
});
