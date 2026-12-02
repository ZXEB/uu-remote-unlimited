#!/usr/bin/env node
// Replace an entry inside an APK/ZIP while keeping all other entries intact.
// Strips stale JAR signature files (META-INF/*.SF|RSA|DSA|EC|MANIFEST.MF) and
// stale baseline profiles whose DEX checksums no longer match after patching.
import fs from 'node:fs';
import zlib from 'node:zlib';

const [src, dst, entryName, newFile] = process.argv.slice(2);
if (!src || !dst || !entryName || !newFile) {
  console.error('usage: node apkreplace.mjs <src.apk> <dst.apk> <entryName> <newFile>');
  process.exit(1);
}

const buf = fs.readFileSync(src);
const data = fs.readFileSync(newFile);

let eocd = -1;
for (let i = buf.length - 22; i >= Math.max(0, buf.length - 65558); i--) {
  if (buf.readUInt32LE(i) === 0x06054b50) { eocd = i; break; }
}
if (eocd < 0) throw new Error('EOCD not found');
const cdCount = buf.readUInt16LE(eocd + 10);
const cdOffset = buf.readUInt32LE(eocd + 16);

const entries = [];
let p = cdOffset;
for (let i = 0; i < cdCount; i++) {
  if (buf.readUInt32LE(p) !== 0x02014b50) throw new Error('bad central dir at ' + p);
  const nameLen = buf.readUInt16LE(p + 28);
  const extraLen = buf.readUInt16LE(p + 30);
  const commentLen = buf.readUInt16LE(p + 32);
  const name = buf.toString('utf8', p + 46, p + 46 + nameLen);
  entries.push({
    name,
    nameLen,
    cdSize: 46 + nameLen + extraLen + commentLen,
    localOffset: buf.readUInt32LE(p + 42),
    method: buf.readUInt16LE(p + 10),
    crc: buf.readUInt32LE(p + 16),
    csize: buf.readUInt32LE(p + 20),
    usize: buf.readUInt32LE(p + 24),
    flags: buf.readUInt16LE(p + 8),
    time: buf.readUInt16LE(p + 12),
    date: buf.readUInt16LE(p + 14),
    madeBy: buf.readUInt16LE(p + 4),
    version: buf.readUInt16LE(p + 6),
    intAttr: buf.readUInt16LE(p + 36),
    extAttr: buf.readUInt32LE(p + 38),
  });
  p += entries[entries.length - 1].cdSize;
}

const tbl = (() => {
  const t = new Int32Array(256);
  for (let n = 0; n < 256; n++) {
    let c = n;
    for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
    t[n] = c;
  }
  return t;
})();

const crc32 = (b) => {
  let c = 0 ^ -1;
  for (let i = 0; i < b.length; i++) c = (c >>> 8) ^ tbl[(c ^ b[i]) & 0xff];
  return (c ^ -1) >>> 0;
};

const shouldStrip = (name) =>
  /^META-INF\/[^/]+\.(SF|RSA|DSA|EC)$/i.test(name) ||
  name === 'META-INF/MANIFEST.MF' ||
  name === 'assets/dexopt/baseline.prof' ||
  name === 'assets/dexopt/baseline.profm';

const chunks = [];
const outEntries = [];
let offset = 0;
let replaced = 0;
let stripped = 0;

for (const e of entries) {
  if (shouldStrip(e.name)) {
    stripped++;
    continue;
  }
  const nameBuf = Buffer.from(e.name, 'utf8');
  let payload, method, crc, usize;
  if (e.name === entryName) {
    crc = crc32(data);
    usize = data.length;
    if (e.method === 8) {
      payload = zlib.deflateRawSync(data, { level: 6 });
      method = 8;
    } else {
      payload = data;
      method = 0;
    }
    replaced++;
  } else {
    const lo = e.localOffset;
    if (buf.readUInt32LE(lo) !== 0x04034b50) throw new Error('bad local header for ' + e.name);
    const lnameLen = buf.readUInt16LE(lo + 26);
    const lextraLen = buf.readUInt16LE(lo + 28);
    const dstart = lo + 30 + lnameLen + lextraLen;
    payload = buf.subarray(dstart, dstart + e.csize);
    method = e.method;
    crc = e.crc;
    usize = e.usize;
  }

  const lh = Buffer.alloc(30);
  lh.writeUInt32LE(0x04034b50, 0);
  lh.writeUInt16LE(e.version, 4);
  lh.writeUInt16LE(e.flags & ~0x08, 6);
  lh.writeUInt16LE(method, 8);
  lh.writeUInt16LE(e.time, 10);
  lh.writeUInt16LE(e.date, 12);
  lh.writeUInt32LE(crc, 14);
  lh.writeUInt32LE(payload.length, 18);
  lh.writeUInt32LE(usize, 22);
  lh.writeUInt16LE(nameBuf.length, 26);
  lh.writeUInt16LE(0, 28);
  chunks.push(lh, nameBuf, payload);
  outEntries.push({ ...e, method, crc, csize: payload.length, usize, localOffset: offset, nameBuf });
  offset += lh.length + nameBuf.length + payload.length;
}

if (replaced !== 1) {
  throw new Error('expected to replace exactly 1 entry for ' + entryName + ', got ' + replaced);
}

const cdStart = offset;
const cds = [];
for (const e of outEntries) {
  const cd = Buffer.alloc(46);
  cd.writeUInt32LE(0x02014b50, 0);
  cd.writeUInt16LE(e.madeBy, 4);
  cd.writeUInt16LE(e.version, 6);
  cd.writeUInt16LE(e.flags & ~0x08, 8);
  cd.writeUInt16LE(e.method, 10);
  cd.writeUInt16LE(e.time, 12);
  cd.writeUInt16LE(e.date, 14);
  cd.writeUInt32LE(e.crc, 16);
  cd.writeUInt32LE(e.csize, 20);
  cd.writeUInt32LE(e.usize, 24);
  cd.writeUInt16LE(e.nameBuf.length, 28);
  cd.writeUInt16LE(0, 30);
  cd.writeUInt16LE(0, 32);
  cd.writeUInt16LE(0, 34);
  cd.writeUInt16LE(e.intAttr, 36);
  cd.writeUInt32LE(e.extAttr, 38);
  cd.writeUInt32LE(e.localOffset, 42);
  cds.push(cd, e.nameBuf);
}
const cdBuf = Buffer.concat(cds);
const eo = Buffer.alloc(22);
eo.writeUInt32LE(0x06054b50, 0);
eo.writeUInt16LE(0, 4);
eo.writeUInt16LE(0, 6);
eo.writeUInt16LE(outEntries.length, 8);
eo.writeUInt16LE(outEntries.length, 10);
eo.writeUInt32LE(cdBuf.length, 12);
eo.writeUInt32LE(cdStart, 16);
eo.writeUInt16LE(0, 20);

fs.writeFileSync(dst, Buffer.concat([...chunks, cdBuf, eo]));
console.log(`entries=${outEntries.length} replaced=${replaced} stripped=${stripped}`);
