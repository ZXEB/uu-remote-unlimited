#!/usr/bin/env node
/**
 * UU Remote Android — entitlement gate & signature-check patch builder.
 *
 * Rebuilds a patched, signed APK from the official download:
 *   1. baksmali3 (dex 038) -> smali
 *   2. apply patches in Z4/a (entitlement resolver) & K8/f (apk_signatures gate)
 *   3. smali3 (--api 26) -> dex.038
 *   4. swap classes.dex into APK (preserving compression & stripping stale sigs/baseline.prof)
 *   5. zipalign + sign (uber-apk-signer)
 *   6. verify dex.038 header, re-disassembled bytecode (no register aliasing), and APK signatures
 *
 * Usage:
 *   node android/build.mjs [path/to/official.apk] [--tools <dir>] [--work <dir>] [--out <dir>] [--name <apk-name>]
 */
import fs from 'node:fs';
import path from 'node:path';
import zlib from 'node:zlib';
import { fileURLToPath } from 'node:url';
import { execFileSync } from 'node:child_process';

const here = path.dirname(fileURLToPath(import.meta.url));
const root = path.resolve(here, '..');

const ANDROID_API = 'https://api.nrd.nie.163.com/api/v1/release/dl/2?channel=gwqd';

const PATCHES = [
  {
    id: 'grant_fallback',
    target: 'Z4/a.smali',
    method: 'w(Ljava/util/Map;Lvb/F;Lvb/s;J)Lvb/v;',
    // Note: w() declares .registers 6 with 5 parameter registers (p0..p4, since J takes 2).
    // That leaves ONLY v0 (r0) as a local; v1 aliases p0 (r1), v2 aliases p1 (r2), v3 aliases p2 (r3).
    // Using distinct physical registers p0 (r1), v0 (r0), p1 (r2), p2 (r3) avoids clobbering p0
    // before invoke-direct <init> (which previously caused an immediate ART VerifyError on launch).
    pattern: /    :cond_32\n    :goto_32\n    const\/4 p0, 0x0\n/g,
    replace:
      '    :cond_32\n' +
      '    :goto_32\n' +
      '    new-instance p0, Lvb/A;\n' +
      '    const/4 v0, 0x0\n' +
      '    sget-object p1, Lvb/s;->c:Lvb/s;\n' +
      '    const/4 p2, 0x1\n' +
      '    invoke-direct {p0, v0, v0, p1, p2}, Lvb/A;-><init>(Ljava/lang/Long;Ljava/lang/Long;Lvb/s;Z)V\n',
    why: 'Return a non-expiring MEMBERSHIP grant when no server grant exists, without aliasing registers.',
  },
  {
    id: 'value_allow_all',
    target: 'Z4/a.smali',
    method: 'z(ILjava/util/ArrayList;)Z',
    pattern: /\.method public static final z\(ILjava\/util\/ArrayList;\)Z[\s\S]*?\.end method/g,
    replace:
      '.method public static final z(ILjava/util/ArrayList;)Z\n' +
      '    .registers 3\n\n' +
      '    const/4 v0, 0x1\n' +
      '    return v0\n' +
      '.end method',
    why: 'Allow concrete quality/fps preset values cleanly without leaving unreachable dead bytecode.',
  },
  {
    id: 'bypass_apk_signature_check',
    target: 'K8/f.smali',
    method: 'invokeSuspend(Ljava/lang/Object;)Ljava/lang/Object;',
    // K8/f invokes LBa/p; case 6 (apk_signatures remote whitelist check) and forces logout/redirect
    // if Boolean.booleanValue() is false. Forcing p1 (r14 < 16) to 1 keeps the coroutine state machine valid.
    pattern: /(invoke-virtual \{p1\}, Ljava\/lang\/Boolean;->booleanValue\(\)Z\n[\s\S]{0,120}?move-result p1\n)([\s\S]{0,80}?if-nez p1, :cond_18a)/g,
    replace: '$1\n    const/4 p1, 0x1\n$2',
    why: 'Bypass online apk_signatures verification so a re-signed APK is not logged out after launch.',
  },
];

function parseArgs(argv) {
  const opts = {
    apkIn: '',
    tools: path.join(root, 'tools'),
    work: path.join(root, 'build', 'android'),
    out: '',
    name: 'uu-remote-4.49.0-unlimited.apk',
  };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === '--tools') opts.tools = path.resolve(argv[++i]);
    else if (a === '--work') opts.work = path.resolve(argv[++i]);
    else if (a === '--out') opts.out = path.resolve(argv[++i]);
    else if (a === '--name') opts.name = argv[++i];
    else if (!a.startsWith('-') && !opts.apkIn) opts.apkIn = path.resolve(a);
  }
  if (!opts.apkIn) opts.apkIn = path.join(opts.work, 'uuyc.apk');
  if (!opts.out) opts.out = path.join(opts.work, 'out');
  return opts;
}

function findJava(toolsDir) {
  const exe = process.platform === 'win32' ? 'java.exe' : 'java';
  const direct = path.join(toolsDir, 'jdk', 'bin', exe);
  if (fs.existsSync(direct)) return direct;
  const jdkDir = path.join(toolsDir, 'jdk');
  if (fs.existsSync(jdkDir)) {
    for (const d of fs.readdirSync(jdkDir)) {
      const cand = path.join(jdkDir, d, 'bin', exe);
      if (fs.existsSync(cand)) return cand;
    }
  }
  if (process.env.JAVA_HOME) {
    const cand = path.join(process.env.JAVA_HOME, 'bin', exe);
    if (fs.existsSync(cand)) return cand;
  }
  return exe;
}

function findJar(toolsDir, candidates) {
  for (const name of candidates) {
    const p = path.join(toolsDir, name);
    if (fs.existsSync(p)) return p;
  }
  throw new Error(`missing tool jar in ${toolsDir}; tried: ${candidates.join(', ')}`);
}

function extractZipEntry(zipPath, targetName) {
  const b = fs.readFileSync(zipPath);
  let eocd = -1;
  for (let i = b.length - 22; i >= Math.max(0, b.length - 65558); i--) {
    if (b.readUInt32LE(i) === 0x06054b50) { eocd = i; break; }
  }
  if (eocd < 0) throw new Error('EOCD not found in ' + zipPath);
  const cdCount = b.readUInt16LE(eocd + 10);
  let pos = b.readUInt32LE(eocd + 16);
  for (let i = 0; i < cdCount; i++) {
    const method = b.readUInt16LE(pos + 10);
    const csize = b.readUInt32LE(pos + 20);
    const nl = b.readUInt16LE(pos + 28);
    const el = b.readUInt16LE(pos + 30);
    const cl = b.readUInt16LE(pos + 32);
    const lo = b.readUInt32LE(pos + 42);
    const name = b.toString('utf8', pos + 46, pos + 46 + nl);
    if (name === targetName) {
      const lnl = b.readUInt16LE(lo + 26);
      const lel = b.readUInt16LE(lo + 28);
      const raw = b.subarray(lo + 30 + lnl + lel, lo + 30 + lnl + lel + csize);
      return method === 8 ? zlib.inflateRawSync(raw) : raw;
    }
    pos += 46 + nl + el + cl;
  }
  return null;
}

function main() {
  const opts = parseArgs(process.argv.slice(2));
  const tmpDir = path.join(opts.work, 'tmp');
  fs.mkdirSync(opts.out, { recursive: true });
  fs.mkdirSync(tmpDir, { recursive: true });

  if (!fs.existsSync(opts.apkIn)) {
    console.error('missing official APK at ' + opts.apkIn + ' (download: ' + ANDROID_API + ')');
    process.exit(1);
  }

  const java = findJava(opts.tools);
  const baksmaliJar = findJar(opts.tools, ['baksmali3.jar', 'baksmali-3.0.10-fat.jar']);
  const smaliJar = findJar(opts.tools, ['smali3.jar', 'smali-3.0.10-fat.jar']);
  const signerJar = findJar(opts.tools, ['uber-apk-signer.jar', 'uber-apk-signer-1.3.0.jar']);

  const childEnv = { ...process.env, TEMP: tmpDir, TMP: tmpDir, TMPDIR: tmpDir };
  const run = (cmd, args) => execFileSync(cmd, args, { stdio: 'inherit', env: childEnv });
  const javaJar = (jar, args) => run(java, ['-Djava.io.tmpdir=' + tmpDir, '-jar', jar, ...args]);

  const smaliDir = path.join(opts.work, 'smali');
  const dexOut = path.join(opts.work, 'classes.dex');
  const unsignedApk = path.join(opts.work, 'patched-unsigned.apk');
  const signOutDir = path.join(opts.work, 'signed');
  const verifyDir = path.join(opts.work, 'verify-smali');

  fs.rmSync(smaliDir, { recursive: true, force: true });
  fs.rmSync(signOutDir, { recursive: true, force: true });
  fs.rmSync(verifyDir, { recursive: true, force: true });
  fs.mkdirSync(signOutDir, { recursive: true });

  console.log('[1/6] baksmali3 (classes.dex)');
  javaJar(baksmaliJar, ['d', opts.apkIn, '-o', smaliDir]);

  console.log('[2/6] applying ' + PATCHES.length + ' patches');
  for (const p of PATCHES) {
    const file = path.join(smaliDir, p.target);
    if (!fs.existsSync(file)) {
      console.error('[fail] ' + p.id + ': target file not found: ' + p.target);
      process.exit(1);
    }
    const raw = fs.readFileSync(file, 'utf8');
    const normalized = raw.replace(/\r\n/g, '\n');
    const matches = normalized.match(p.pattern);
    if (!matches || matches.length !== 1) {
      console.error(`[fail] ${p.id}: expected 1 match in ${p.target}, found ${matches ? matches.length : 0}`);
      process.exit(1);
    }
    const patched = normalized.replace(p.pattern, p.replace);
    fs.writeFileSync(file, patched, 'utf8');
    console.log('      ' + p.id + ' ok');
  }

  console.log('[3/6] smali3 -> dex.038 (--api 26)');
  javaJar(smaliJar, ['a', '--api', '26', smaliDir, '-o', dexOut]);

  console.log('[4/6] swapping classes.dex into APK');
  run(process.execPath, [path.join(here, 'apkreplace.mjs'), opts.apkIn, unsignedApk, 'classes.dex', dexOut]);

  console.log('[5/6] zipalign + sign (uber-apk-signer)');
  javaJar(signerJar, ['--apks', unsignedApk, '--out', signOutDir]);

  const signedCandidates = fs.readdirSync(signOutDir).filter((f) => f.endsWith('.apk'));
  if (signedCandidates.length !== 1) {
    throw new Error('expected 1 signed apk in ' + signOutDir + ', found: ' + signedCandidates.join(', '));
  }
  const finalApk = path.join(opts.out, opts.name);
  fs.copyFileSync(path.join(signOutDir, signedCandidates[0]), finalApk);

  console.log('[6/6] verifying final APK (dex.038 + bytecode + signature)');
  const finalDex = extractZipEntry(finalApk, 'classes.dex');
  if (!finalDex) throw new Error('classes.dex missing in final APK');
  const magic = finalDex.subarray(0, 8).toString('latin1');
  if (magic !== 'dex\n038\0') {
    throw new Error('unexpected dex magic: ' + JSON.stringify(magic));
  }
  console.log('      dex header: dex.038 ok');

  javaJar(baksmaliJar, ['d', finalApk, '--classes', 'LZ4/a;,LK8/f;', '-o', verifyDir]);
  const vZ4 = fs.readFileSync(path.join(verifyDir, 'Z4/a.smali'), 'utf8').replace(/\r\n/g, '\n');
  const wMatch = vZ4.match(/\.method public static final w\(Ljava\/util\/Map;Lvb\/F;Lvb\/s;J\)Lvb\/v;[\s\S]*?\.end method/);
  if (!wMatch) throw new Error('verify failed: Z4/a.w not found');
  const wBody = wMatch[0];
  if (!wBody.includes('new-instance p0, Lvb/A;') ||
      !wBody.includes('invoke-direct {p0, v0, v0, p1, p2}, Lvb/A;-><init>(Ljava/lang/Long;Ljava/lang/Long;Lvb/s;Z)V')) {
    throw new Error('verify failed: Z4/a.w patched instruction sequence missing\n' + wBody);
  }
  const afterNew = wBody.slice(wBody.indexOf('new-instance p0, Lvb/A;'));
  if (afterNew.includes('const/4 p0, 0x0')) {
    throw new Error('verify failed: register aliasing detected (p0 clobbered before <init>)');
  }
  console.log('      Z4/a.w bytecode ok (no register aliasing)');

  const zMatch = vZ4.match(/\.method public static final z\(ILjava\/util\/ArrayList;\)Z[\s\S]*?\.end method/);
  if (!zMatch || !zMatch[0].includes('const/4 v0, 0x1') || !zMatch[0].includes('return v0')) {
    throw new Error('verify failed: Z4/a.z patch missing');
  }
  console.log('      Z4/a.z bytecode ok');

  const vK8 = fs.readFileSync(path.join(verifyDir, 'K8/f.smali'), 'utf8').replace(/\r\n/g, '\n');
  if (!/const\/4 p1, 0x1\s+(?:\.line \d+\s+)*if-nez p1, :cond_[0-9a-f]+/.test(vK8)) {
    throw new Error('verify failed: K8/f signature bypass missing');
  }
  console.log('      K8/f signature-check bypass ok');

  javaJar(signerJar, ['-y', '--apks', finalApk]);
  console.log('DONE: ' + finalApk + ' (' + fs.statSync(finalApk).size + ' bytes)');
}

main();
