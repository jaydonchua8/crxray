import { deflateRawSync, crc32 } from "node:zlib";
import { mkdtempSync, mkdirSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, dirname } from "node:path";

/** Builds a zip archive in memory. Entries are deflated unless `store` is set. */
export function makeZip(files, { store = false } = {}) {
  const locals = [];
  const centrals = [];
  let offset = 0;
  for (const [name, content] of Object.entries(files)) {
    const data = Buffer.from(content);
    const body = store ? data : deflateRawSync(data);
    const nameBuf = Buffer.from(name);
    const crc = crc32(data);
    const local = Buffer.alloc(30);
    local.writeUInt32LE(0x04034b50, 0); local.writeUInt16LE(20, 4); local.writeUInt16LE(store ? 0 : 8, 8);
    local.writeUInt32LE(crc, 14); local.writeUInt32LE(body.length, 18); local.writeUInt32LE(data.length, 22);
    local.writeUInt16LE(nameBuf.length, 26);
    const central = Buffer.alloc(46);
    central.writeUInt32LE(0x02014b50, 0); central.writeUInt16LE(20, 4); central.writeUInt16LE(20, 6);
    central.writeUInt16LE(store ? 0 : 8, 10); central.writeUInt32LE(crc, 16); central.writeUInt32LE(body.length, 20);
    central.writeUInt32LE(data.length, 24); central.writeUInt16LE(nameBuf.length, 28); central.writeUInt32LE(offset, 42);
    locals.push(local, nameBuf, body);
    centrals.push(central, nameBuf);
    offset += 30 + nameBuf.length + body.length;
  }
  const cd = Buffer.concat(centrals);
  const end = Buffer.alloc(22);
  end.writeUInt32LE(0x06054b50, 0); end.writeUInt16LE(Object.keys(files).length, 8); end.writeUInt16LE(Object.keys(files).length, 10);
  end.writeUInt32LE(cd.length, 12); end.writeUInt32LE(offset, 16);
  return Buffer.concat([...locals, cd, end]);
}

/** Wraps a zip in a CRX3 header (the header contents are not verified by the scanner). */
export function makeCrx3(zip) {
  const header = Buffer.from("fake signed header bytes");
  const pre = Buffer.alloc(12);
  pre.write("Cr24", 0, "latin1"); pre.writeUInt32LE(3, 4); pre.writeUInt32LE(header.length, 8);
  return Buffer.concat([pre, header, zip]);
}

export function makeCrx2(zip) {
  const key = Buffer.from("public-key"), sig = Buffer.from("signature!");
  const pre = Buffer.alloc(16);
  pre.write("Cr24", 0, "latin1"); pre.writeUInt32LE(2, 4); pre.writeUInt32LE(key.length, 8); pre.writeUInt32LE(sig.length, 12);
  return Buffer.concat([pre, key, sig, zip]);
}

export function tempDir() {
  return mkdtempSync(join(tmpdir(), "crxray-test-"));
}

/** Writes { "a/b.js": "..." } into a folder and returns its path. */
export function writeTree(root, files) {
  for (const [name, content] of Object.entries(files)) {
    const full = join(root, name);
    mkdirSync(dirname(full), { recursive: true });
    writeFileSync(full, typeof content === "string" ? content : JSON.stringify(content));
  }
  return root;
}
