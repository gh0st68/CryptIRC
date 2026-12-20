'use strict';
// Signed update manifests. No Electron dependency, so it can be tested with
// plain Node.
//
// The update feed (desktop.json on the website) is NOT trusted: anyone who can
// change the website could change it. Every manifest is signed with the
// CryptIRC desktop release key (Ed25519, kept offline from the website); the
// app carries only the public half below. A manifest is acted on only when its
// signature verifies, it names this product, and it offers a strictly newer
// version. Each download is then checked against the SHA-256 and size in that
// signed manifest before anything is installed. A compromised website can at
// worst withhold an update; it cannot supply one.
//
// desktop.json: { "payload": "<base64 of the manifest JSON bytes>", "sig": "<base64 Ed25519 signature of those bytes>" }
// manifest:     { "product": "cryptirc-desktop", "version": "1.0.1", "date": "2026-12-20",
//                 "notes": "…", "page": "https://cryptirc.com/#download",
//                 "files": { "linux-x64": { "url": "https://…", "sha256": "<hex>", "size": 123 }, … } }

const crypto = require('node:crypto');

const PRODUCT = 'cryptirc-desktop';
// The release public key. Its private half signs desktop.json at release time.
const RELEASE_PUBLIC_KEY = `-----BEGIN PUBLIC KEY-----
MCowBQYDK2VwAyEAwdOA5L7WtbV8guXnpJpkJLB4i2rslH9bTC2Sfqf7EH8=
-----END PUBLIC KEY-----
`;
const MAX_FEED_BYTES = 64 * 1024;
const MAX_FILE_BYTES = 400 * 1024 * 1024;
const PLATFORM_KEYS = ['linux-x64', 'linux-arm64', 'win-x64', 'win-arm64', 'mac-x64', 'mac-arm64'];

function platformKey(platform = process.platform, arch = process.arch) {
  const os = { linux: 'linux', win32: 'win', darwin: 'mac' }[platform];
  const cpu = { x64: 'x64', arm64: 'arm64' }[arch];
  return os && cpu ? `${os}-${cpu}` : null;
}

// Plain x.y.z only; anything else is not a version this app installs.
function parseVersion(v) {
  const m = typeof v === 'string' && /^(\d{1,6})\.(\d{1,6})\.(\d{1,6})$/.exec(v);
  return m && m[0] === v ? m.slice(1).map(Number) : null;
}
function compareVersions(a, b) {
  const x = parseVersion(a), y = parseVersion(b);
  if (!x || !y) return NaN;
  for (let i = 0; i < 3; i++) if (x[i] !== y[i]) return x[i] < y[i] ? -1 : 1;
  return 0;
}

function httpsUrl(raw) {
  if (typeof raw !== 'string' || raw.length > 2048 || !/^https:\/\//i.test(raw) ||
      /[\\\u0000-\u0020\u007f]/.test(raw)) return null;
  try {
    const u = new URL(raw);
    return u.protocol === 'https:' && u.hostname && !u.username && !u.password ? u.href : null;
  } catch { return null; }
}

const UNSAFE_TEXT = /[\u0000-\u0009\u000b-\u001f\u007f-\u009f\u061c\u200e\u200f\u2028\u2029\u202a-\u202e\u2066-\u2069]/g;
function cleanNotes(s) {
  if (typeof s !== 'string') return '';
  const t = s.replace(UNSAFE_TEXT, ' ').replace(/\n{3,}/g, '\n\n').trim();
  return t.length > 1500 ? t.slice(0, 1499) + '…' : t;
}

// Verifies a raw desktop.json body. Returns
//   { kind: 'invalid', reason }                 signature, format or product wrong
//   { kind: 'current', version }                nothing newer (or newer but not for this platform)
//   { kind: 'update', version, notes, page, file: { url, sha256, size } }
function checkFeed(body, { currentVersion, platform, publicKey = RELEASE_PUBLIC_KEY } = {}) {
  const bad = (reason) => ({ kind: 'invalid', reason });
  try {
    if (typeof body !== 'string' || Buffer.byteLength(body) > MAX_FEED_BYTES) return bad('size');
    const outer = JSON.parse(body);
    if (!outer || typeof outer.payload !== 'string' || typeof outer.sig !== 'string') return bad('format');
    const payload = Buffer.from(outer.payload, 'base64');
    const sig = Buffer.from(outer.sig, 'base64');
    // Buffer.from(base64) skips junk silently: require the canonical encoding.
    if (payload.toString('base64') !== outer.payload || sig.toString('base64') !== outer.sig) return bad('encoding');
    if (sig.length !== 64) return bad('signature');
    let key;
    try { key = crypto.createPublicKey(publicKey); } catch { return bad('key'); }
    if (key.asymmetricKeyType !== 'ed25519') return bad('key');
    if (!crypto.verify(null, payload, key, sig)) return bad('signature');
    const m = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(payload));
    if (!m || m.product !== PRODUCT) return bad('product');
    if (!parseVersion(m.version)) return bad('version');
    const cmp = compareVersions(m.version, currentVersion);
    if (Number.isNaN(cmp)) return bad('version');
    if (cmp <= 0) return { kind: 'current', version: m.version };
    const page = httpsUrl(m.page) || '';
    const f = m.files && typeof m.files === 'object' && Object.hasOwn(m.files, platform) ? m.files[platform] : null;
    if (!PLATFORM_KEYS.includes(platform) || !f) return { kind: 'current', version: m.version, page, notes: cleanNotes(m.notes), unavailable: true };
    const url = httpsUrl(f.url);
    if (!url || typeof f.sha256 !== 'string' || f.sha256.length !== 64 || !/^[0-9a-f]+$/.test(f.sha256) ||
        !Number.isSafeInteger(f.size) || f.size <= 0 || f.size > MAX_FILE_BYTES) return bad('file');
    return { kind: 'update', version: m.version, notes: cleanNotes(m.notes), page, file: { url, sha256: f.sha256, size: f.size } };
  } catch { return bad('format'); }
}

// A connection that stops sending (common over Tor) is given up after this
// long without data; it used to hang the check, and updateBusy with it, for
// the rest of the run ("already checking for updates").
const FETCH_IDLE_MS = 60 * 1000;
async function fetchCapped(requestOnSession, url, maxBytes, onChunk) {
  const target = httpsUrl(url);
  if (!target) throw new Error('update requests require HTTPS');
  const request = requestOnSession({ url: target, credentials: 'omit',
    bypassCustomProtocolHandlers: true, redirect: 'manual', headers: { 'Cache-Control': 'no-cache, no-store' } });
  let idle = null;
  let response = null;
  let failure = null;
  let redirects = 0;
  let complete = false;
  try {
    const res = await new Promise((resolve, reject) => {
      const fail = (err) => {
        failure ??= err;
        if (response) response.destroy();
        reject(err);
      };
      idle = setTimeout(() => {
        fail(new Error('the server stopped responding'));
        request.abort();
      }, FETCH_IDLE_MS);
      request.on('response', (res) => {
        response = res;
        res.on('error', fail);
        if (failure) res.destroy();
        else { idle.refresh(); resolve(res); }
      });
      request.on('error', fail);
      request.on('abort', () => fail(new Error('the update request was aborted')));
      request.on('redirect', (_status, _method, next) => {
        if (!httpsUrl(next) || ++redirects > 10) {
          fail(new Error('the update server returned an unsafe redirect or too many redirects'));
          request.abort();
          return;
        }
        idle.refresh();
        try { request.followRedirect(); }
        catch (err) { fail(err); request.abort(); }
      });
      request.end();
    });
    if (res.statusCode !== 200) throw new Error(`HTTP ${res.statusCode}`);
    let total = 0;
    for await (const chunk of res) {
      idle.refresh();
      total += chunk.length;
      if (total > maxBytes) throw new Error('response larger than expected');
      onChunk(chunk, total);
    }
    if (failure) throw failure;
    complete = true;
    return total;
  } catch (err) {
    throw failure || err;
  } finally {
    clearTimeout(idle);
    if (!complete) request.abort();
  }
}

module.exports = { PRODUCT, RELEASE_PUBLIC_KEY, MAX_FEED_BYTES, MAX_FILE_BYTES, PLATFORM_KEYS,
  platformKey, parseVersion, compareVersions, checkFeed, cleanNotes, httpsUrl, fetchCapped };
