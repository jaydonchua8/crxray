import { inflateRawSync } from "node:zlib";

/** Entries whose names match are recorded in `skipped`, not loaded, when they exceed `maxBytes`. */
export interface SizeLimit { match: RegExp; maxBytes: number; skipped: Map<string, number> }

/** Reads every file in a zip archive. Supports stored and deflated entries (all Chrome packages use these). */
export function readZip(buf: Buffer, limit?: SizeLimit): Map<string, Buffer> {
  const eocd = findEndOfCentralDirectory(buf);
  const count = buf.readUInt16LE(eocd + 10);
  let p = buf.readUInt32LE(eocd + 16);
  const files = new Map<string, Buffer>();
  for (let i = 0; i < count; i++) {
    if (buf.readUInt32LE(p) !== 0x02014b50) throw new Error("Corrupt zip: bad central directory entry");
    const method = buf.readUInt16LE(p + 10);
    const compressedSize = buf.readUInt32LE(p + 20);
    const declaredSize = buf.readUInt32LE(p + 24);
    const nameLen = buf.readUInt16LE(p + 28);
    const extraLen = buf.readUInt16LE(p + 30);
    const commentLen = buf.readUInt16LE(p + 32);
    const localOffset = buf.readUInt32LE(p + 42);
    const name = buf.toString("utf8", p + 46, p + 46 + nameLen);
    p += 46 + nameLen + extraLen + commentLen;
    if (name.endsWith("/")) continue;

    if (buf.readUInt32LE(localOffset) !== 0x04034b50) throw new Error(`Corrupt zip: bad local header for ${name}`);
    const localNameLen = buf.readUInt16LE(localOffset + 26);
    const localExtraLen = buf.readUInt16LE(localOffset + 28);
    const start = localOffset + 30 + localNameLen + localExtraLen;
    const data = buf.subarray(start, start + compressedSize);
    const path = normalizePath(name);
    const capped = limit?.match.test(path) ? limit : undefined;
    // A later entry with the same name replaces an earlier one.
    files.delete(path);
    limit?.skipped.delete(path);
    const size = method === 0 ? data.length : declaredSize;
    if (capped && size > capped.maxBytes) capped.skipped.set(path, size);
    else if (method === 0) files.set(path, Buffer.from(data));
    else if (method === 8) files.set(path, inflate(data, name, capped?.maxBytes));
    else throw new Error(`Unsupported zip compression method ${method} for ${name}`);
  }
  return files;
}

/** The declared size can lie, so capped entries also stop inflating at the limit. */
function inflate(data: Buffer, name: string, maxBytes?: number): Buffer {
  try {
    return inflateRawSync(data, maxBytes ? { maxOutputLength: maxBytes } : {});
  } catch (e) {
    if ((e as NodeJS.ErrnoException).code !== "ERR_BUFFER_TOO_LARGE") throw e;
    throw new Error(`Corrupt zip: ${name} is larger than its declared size`);
  }
}

function findEndOfCentralDirectory(buf: Buffer): number {
  const min = Math.max(0, buf.length - 0xffff - 22);
  for (let i = buf.length - 22; i >= min; i--) {
    if (buf.readUInt32LE(i) === 0x06054b50) return i;
  }
  throw new Error("Not a zip file (no end of central directory record)");
}

/** Returns the zip payload of a .crx package (CRX2 or CRX3), or the buffer itself if it is already a zip. */
export function unwrapCrx(buf: Buffer): Buffer {
  if (buf.length >= 4 && buf.toString("latin1", 0, 4) === "Cr24") {
    const version = buf.readUInt32LE(4);
    if (version === 3) return buf.subarray(12 + buf.readUInt32LE(8));
    if (version === 2) return buf.subarray(16 + buf.readUInt32LE(8) + buf.readUInt32LE(12));
    throw new Error(`Unsupported CRX version ${version}`);
  }
  return buf;
}

export function normalizePath(p: string): string {
  return p.replace(/\\/g, "/").replace(/^\.?\//, "");
}
