import test from "node:test";
import assert from "node:assert/strict";
import { tokenize } from "../dist/js.js";

const vals = (src, type) => tokenize(src).filter((t) => t.type === type).map((t) => t.value);

test("comments are skipped", () => {
  assert.deepEqual(vals("// eval(x)\n/* fetch() */ a", "ident"), ["a"]);
});

test("strings are unescaped", () => {
  assert.deepEqual(vals(`"a\\n\\x41\\u0042\\u{43}" 'it\\'s'`, "string"), ["a\nABC", "it's"]);
});

test("regex literals are not read as strings or comments", () => {
  const t = tokenize("x = /\\/\\/ not a comment \"q\"/g; y");
  assert.equal(t.filter((x) => x.type === "regex").length, 1);
  assert.deepEqual(vals("x = /\"/g; y", "string"), []);
  assert.deepEqual(vals("x = /[/]\"/g; y", "ident"), ["x", "y"]);
});

test("division is not mistaken for a regex", () => {
  assert.deepEqual(vals("a = b / c / d; e", "ident"), ["a", "b", "c", "d", "e"]);
  assert.deepEqual(vals("f(x) / 2 / g", "ident"), ["f", "x", "g"]);
});

test("template literals keep interpolated code as tokens", () => {
  const t = tokenize("`https://a.io/${ {k: fetch(u)}.k }/x` + z");
  assert.deepEqual(t.filter((x) => x.type === "template").map((x) => x.value), ["https://a.io/", "/x"]);
  assert.deepEqual(t.filter((x) => x.type === "ident").map((x) => x.value), ["k", "fetch", "u", "k", "z"]);
});

test("line numbers survive comments and template text", () => {
  const t = tokenize("a\n/* x\n y */\n`\n`\nb");
  assert.equal(t.find((x) => x.value === "b").line, 6);
});

test("optional chaining is treated as member access", () => {
  const t = tokenize("chrome?.cookies?.getAll()");
  assert.deepEqual(t.map((x) => x.value), ["chrome", ".", "cookies", ".", "getAll", "(", ")"]);
});
