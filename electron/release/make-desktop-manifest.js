#!/usr/bin/env node
'use strict';
// Builds and signs desktop.json (the CryptIRC Desktop update feed).
// Run where the release key lives (frozen), after the release files exist:
//
//   node electron/release/make-desktop-manifest.js \
//     --version 1.0.1 \
//     --key ~/.cryptirc-signing/desktop-release-ed25519.pem \
//     --base-url https://github.com/gh0st68/CryptIRC/releases/download/desktop-v1.0.1/ \
//     --page https://github.com/gh0st68/CryptIRC/releases/tag/desktop-v1.0.1 \
//     --notes-file notes.txt \
//     --file linux-x64=dist/CryptIRC-Desktop-1.0.1.AppImage \
//     --file win-x64=dist/CryptIRC-Desktop-Setup-1.0.1.exe \
//     --file mac-x64=dist/CryptIRC-Desktop-1.0.1-x64-mac.zip \
//     --file mac-arm64=dist/CryptIRC-Desktop-1.0.1-arm64-mac.zip \
//     --out desktop.json
//
// Refuses to sign with any key other than the one built into the app
// (update.js), and verifies its own output with the app's checker before
// writing it.

const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const update = require('../update');

function die(msg) { console.error(`error: ${msg}`); process.exit(1); }

const args = { files: [] };
const argv = process.argv.slice(2);
for (let i = 0; i < argv.length; i++) {
  const a = argv[i];
  const val = () => { if (i + 1 >= argv.length) die(`${a} needs a value`); return argv[++i]; };
  if (a === '--version') args.version = val();
  else if (a === '--key') args.key = val();
  else if (a === '--base-url') args.baseUrl = val();
  else if (a === '--page') args.page = val();
  else if (a === '--notes-file') args.notesFile = val();
  else if (a === '--out') args.out = val();
  else if (a === '--file') args.files.push(val());
  else die(`unknown argument ${a}`);
}
if (!update.parseVersion(args.version) || update.compareVersions(args.version, '0.0.0') <= 0) die('--version must be a positive x.y.z version');
if (!args.key) die('--key is required');
if (!args.out) die('--out is required');
if (!args.files.length) die('at least one --file platform=path is required');
const baseUrl = update.httpsUrl(args.baseUrl);
if (!baseUrl || !baseUrl.endsWith('/') || /[?#]/.test(baseUrl)) die('--base-url must be HTTPS and end with /');
const page = args.page === undefined ? '' : update.httpsUrl(args.page);
if (page === null) die('--page must be HTTPS');

const versionToken = new RegExp(`(?<![0-9])(?<![0-9]\\.)${args.version.replace(/\./g, '\\.')}(?![0-9]|\\.[0-9])`);
const extensions = { linux: '.AppImage', win: '.exe', mac: '.zip' };
const artifacts = new Map();
for (const spec of args.files) {
  const eq = spec.indexOf('=');
  const platform = spec.slice(0, eq);
  const file = spec.slice(eq + 1);
  if (eq < 1 || !update.PLATFORM_KEYS.includes(platform)) die(`bad --file ${spec} (platforms: ${update.PLATFORM_KEYS.join(', ')})`);
  if (artifacts.has(platform)) die(`${platform} given twice`);
  const name = path.basename(file);
  if (!versionToken.test(name)) die(`${name} does not contain the version ${args.version}`);
  const ext = extensions[platform.split('-')[0]];
  if (!name.endsWith(ext)) die(`${platform} requires a ${ext} artifact`);
  artifacts.set(platform, { file, name });
}

let previousOutput;
try { previousOutput = fs.statSync(args.out, { bigint: true }); }
catch (err) { if (err.code !== 'ENOENT') die(`cannot read output path: ${err.code}`); }
const inputs = new Map();
const sameFile = (a, b) => ['dev', 'ino', 'size', 'mtimeNs', 'ctimeNs'].every((key) => a[key] === b[key]);
function checkOutputIsSeparate(file, stat) {
  if (path.resolve(args.out) === path.resolve(file) ||
      (previousOutput && previousOutput.dev === stat.dev && previousOutput.ino === stat.ino)) {
    die('the output must be separate from the signing key, notes and release files');
  }
}
function openInput(file) {
  const fd = fs.openSync(file, fs.constants.O_RDONLY | (fs.constants.O_NONBLOCK || 0));
  const stat = fs.fstatSync(fd, { bigint: true });
  if (!stat.isFile()) die(`${file}: not a regular file`);
  checkOutputIsSeparate(file, stat);
  return { fd, stat };
}
function readInput(file, limit, consume) {
  const { fd, stat } = openInput(file);
  try {
    if (stat.size > BigInt(limit)) die(`${file}: file is too large`);
    const chunk = Buffer.alloc(Math.min(limit, 64 * 1024));
    let size = 0;
    for (;;) {
      const count = fs.readSync(fd, chunk);
      if (!count) break;
      size += count;
      if (size > limit) die(`${file}: file is too large`);
      consume(chunk.subarray(0, count));
    }
    const after = fs.fstatSync(fd, { bigint: true });
    if (BigInt(size) !== stat.size || !sameFile(stat, after)) {
      die(`${file}: file changed while reading it`);
    }
    if (inputs.has(file) && !sameFile(inputs.get(file), after)) die(`${file}: file changed between reads`);
    inputs.set(file, after);
    return size;
  } finally { fs.closeSync(fd); }
}
function readText(file, limit) {
  const parts = [];
  readInput(file, limit, (chunk) => { parts.push(Buffer.from(chunk)); });
  return new TextDecoder('utf-8', { fatal: true }).decode(Buffer.concat(parts));
}

const privateKey = crypto.createPrivateKey(readText(args.key, 64 * 1024));
if (privateKey.asymmetricKeyType !== 'ed25519') die('the key is not Ed25519');
const derived = crypto.createPublicKey(privateKey).export({ type: 'spki', format: 'der' });
const builtIn = crypto.createPublicKey(update.RELEASE_PUBLIC_KEY).export({ type: 'spki', format: 'der' });
if (!derived.equals(builtIn)) die('this key does not match the release public key built into the app (update.js)');

const files = {};
for (const [platform, { file, name }] of artifacts) {
  const url = new URL(encodeURIComponent(name), baseUrl).href;
  const hash = crypto.createHash('sha256');
  const size = readInput(file, update.MAX_FILE_BYTES, (chunk) => hash.update(chunk));
  if (!size) die(`${file}: empty release file`);
  const sha256 = hash.digest('hex');
  if (Object.values(files).some((other) => other.url === url && other.sha256 !== sha256)) {
    die(`${name}: different artifacts would be published at the same URL`);
  }
  files[platform] = { url, sha256, size };
}

const manifest = {
  product: update.PRODUCT,
  version: args.version,
  date: new Date().toISOString().slice(0, 10),
  notes: args.notesFile ? readText(args.notesFile, update.MAX_FEED_BYTES).trim() : '',
  ...(page ? { page } : {}),
  files,
};
const payload = Buffer.from(JSON.stringify(manifest));
const doc = JSON.stringify({ payload: payload.toString('base64'), sig: crypto.sign(null, payload, privateKey).toString('base64') }) + '\n';

// Self-check with the app's own verifier, for every platform.
for (const platform of Object.keys(files)) {
  const r = update.checkFeed(doc, { currentVersion: '0.0.0', platform });
  const f = files[platform];
  if (r.kind !== 'update' || r.version !== args.version || r.page !== page ||
      r.file.sha256 !== f.sha256 || r.file.url !== f.url || r.file.size !== f.size) {
    die(`self-check failed for ${platform}: ${JSON.stringify(r)}`);
  }
}
const tmp = path.join(path.dirname(args.out), `.desktop-manifest-${crypto.randomUUID()}.tmp`);
const fd = fs.openSync(tmp, 'wx', 0o644);
try {
  try { fs.writeFileSync(fd, doc); fs.fsyncSync(fd); }
  finally { fs.closeSync(fd); }
  for (const [file, before] of inputs) {
    if (!sameFile(before, fs.statSync(file, { bigint: true }))) throw new Error(`${file}: input changed before publication`);
  }
  let currentOutput;
  try { currentOutput = fs.statSync(args.out, { bigint: true }); }
  catch (err) { if (err.code !== 'ENOENT') throw err; }
  if (previousOutput ? !currentOutput || !sameFile(previousOutput, currentOutput) : currentOutput) {
    throw new Error('the output path changed while signing');
  }
  fs.renameSync(tmp, args.out);
} finally { fs.rmSync(tmp, { force: true }); }
console.log(`wrote ${args.out}: ${args.version}, platforms ${Object.keys(files).join(', ')}, ${doc.length} bytes`);
for (const [p, f] of Object.entries(files)) console.log(`  ${p}  ${f.size}  ${f.sha256}  ${f.url}`);
