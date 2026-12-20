'use strict';

const fs = require('node:fs');
const { isIP } = require('node:net');
const { randomUUID } = require('node:crypto');
const strictUtf8 = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true });

const SERVER_URL_HELP = 'Use HTTPS. Plain HTTP is for local development only: localhost, 127.0.0.1, or [::1].';
const LOOPBACK_HTTP = /^http:\/\/(?:localhost|127\.0\.0\.1|\[::1\])(?::\d+)?(?:[/?#]|$)/i;
const MAX_URL_LENGTH = 4096;

function webUrl(raw) {
  if (typeof raw !== 'string' || raw.length > MAX_URL_LENGTH) return null;
  const text = raw.trim();
  if (!/^https?:\/\//i.test(text) || /[\\\u0000-\u001f\u007f]/.test(text)) return null;
  try {
    const url = new URL(text);
    if (!url.hostname || url.username || url.password || url.href.length > MAX_URL_LENGTH) return null;
    if (url.protocol === 'http:' && !LOOPBACK_HTTP.test(text)) return null;
    return url.protocol === 'https:' || url.protocol === 'http:' ? url : null;
  } catch { return null; }
}

function isPasteUrl(url) {
  // Decode valid escapes individually so an unrelated malformed escape does
  // not hide a paste path from the navigation and bridge policy.
  return /\/paste\//.test(url.pathname.replace(/%([0-9a-f]{2})/gi, (_, hex) => String.fromCharCode(parseInt(hex, 16))));
}

function normalizeServerUrl(raw) {
  const url = webUrl(raw);
  if (!url) return null;
  if (!url.pathname.endsWith('/')) url.pathname += '/';
  return url.href.length <= MAX_URL_LENGTH && !isPasteUrl(url) ? url.href : null;
}

// A FIFO or device at a profile path must not block the main process.
function readProfileFile(file) {
  const fd = fs.openSync(file, fs.constants.O_RDONLY | (fs.constants.O_NONBLOCK || 0));
  try {
    if (!fs.fstatSync(fd).isFile()) throw new Error('expected a regular profile file');
    return fs.readFileSync(fd);
  } finally { fs.closeSync(fd); }
}

// Only a missing settings file or one with no custom URL is a default profile.
function loadConfig(file) {
  let cfg;
  try { cfg = JSON.parse(strictUtf8.decode(readProfileFile(file))); }
  catch (err) {
    if (err.code === 'ENOENT') {
      // A dangling symlink is existing settings, not a fresh profile.
      try { fs.lstatSync(file); }
      catch (statErr) { if (statErr.code === 'ENOENT') return { kind: 'valid', config: {} }; }
    }
    return { kind: 'damaged', config: {} };
  }
  if (!cfg || typeof cfg !== 'object' || Array.isArray(cfg)) return { kind: 'damaged', config: {} };
  const hasUrl = Object.hasOwn(cfg, 'url');
  // A blocked server address is reported, but the rest of the settings are
  // still read: replacing the address must not silently drop the proxy (a
  // Tor user would then connect directly) or the other preferences.
  let blocked = null;
  if (hasUrl) {
    const url = normalizeServerUrl(cfg.url);
    if (url) cfg.url = url;
    else {
      // Only prefill a simple legacy HTTP URL; don't render arbitrary corrupt data.
      blocked = legacyUrl(cfg.url);
      delete cfg.url;
    }
  }
  // A syntactically valid but unrecognized settings object is not evidence
  // that the user picked the hosted default. Custom valid URLs can still be
  // used when unrelated layout settings need to be discarded.
  if (!hasUrl && Object.keys(cfg).some((key) => !['bounds', 'isMaximized', 'zoomLevel', ...PREF_KEYS].includes(key))) {
    return { kind: 'damaged', config: {} };
  }
  // A proxy setting that cannot be read must not silently become a direct
  // connection: someone who chose Tor would leak their address. Fail closed.
  if (Object.hasOwn(cfg, 'proxy')) {
    const proxy = normalizeProxy(cfg.proxy);
    if (!proxy) return { kind: 'damaged', config: {} };
    if (proxy.mode === 'direct') delete cfg.proxy; else cfg.proxy = proxy;
  }
  // Preferences: an unreadable value falls back to its default.
  for (const key of PREF_KEYS) {
    if (key === 'proxy' || !Object.hasOwn(cfg, key)) continue;
    const value = normalizePref(key, cfg[key]);
    if (value === undefined) delete cfg[key]; else cfg[key] = value;
  }
  if (Object.hasOwn(cfg, 'bounds')) {
    const { x, y, width, height } = cfg.bounds || {};
    delete cfg.bounds;
    if ([x, y, width, height].every((n) => Number.isInteger(n) && Math.abs(n) <= 32768) && width > 0 && height > 0) {
      cfg.bounds = { x, y, width, height };
    } else if (!hasUrl) return { kind: 'damaged', config: {} };
  }
  for (const [key, valid] of [['isMaximized', typeof cfg.isMaximized === 'boolean'],
    ['zoomLevel', Number.isFinite(cfg.zoomLevel) && Math.abs(cfg.zoomLevel) <= 10]]) {
    if (!valid && Object.hasOwn(cfg, key)) {
      if (!hasUrl) return { kind: 'damaged', config: {} };
      delete cfg[key];
    }
  }
  if (blocked !== null) return { kind: 'blocked', config: cfg, previousUrl: blocked };
  return { kind: 'valid', config: cfg };
}

// ─── Desktop preferences ─────────────────────────────────────────────────────
const PREF_KEYS = ['closeToTray', 'trayHintShown', 'globalShortcut', 'hideFromCapture', 'updateCheck',
  'skippedVersion', 'dndUntil', 'recentServers', 'spellLanguages', 'proxy'];
const BOOL_PREFS = new Set(['closeToTray', 'trayHintShown', 'globalShortcut', 'hideFromCapture', 'updateCheck']);
// The global shortcut is opt-in: on Windows Ctrl+Alt+C is also AltGr+C, which
// types "&" (Czech, Slovak, Hungarian) or "ć" (Polish) in every other program,
// and on macOS Cmd+Option+C is Finder's "Copy as Pathname".
const PREF_DEFAULTS = { closeToTray: true, trayHintShown: false, globalShortcut: false, hideFromCapture: false, updateCheck: true };
const MAX_RECENT = 8;
// Chromium's dictionary names: "fr", "de-DE", "es-419", "en-GB-oxendict".
const SPELL_LANG = /^[a-z]{2,3}(?:-[A-Za-z0-9]{2,8}){0,2}(?![\s\S])/;
const VERSION = /^\d{1,6}\.\d{1,6}\.\d{1,6}(?![\s\S])/;

function pref(cfg, key) {
  return cfg && Object.hasOwn(cfg, key) && normalizePref(key, cfg[key]) !== undefined ? cfg[key] : PREF_DEFAULTS[key];
}

// The canonical form of one preference, or undefined when it is unusable.
function normalizePref(key, value) {
  if (BOOL_PREFS.has(key)) return typeof value === 'boolean' ? value : undefined;
  switch (key) {
    case 'skippedVersion': return typeof value === 'string' && VERSION.test(value) ? value : undefined;
    // 0 = off, -1 = until turned off, otherwise the end time in ms.
    case 'dndUntil': return value === -1 || (Number.isSafeInteger(value) && value >= 0 && value <= 8640000000000000) ? value : undefined;
    case 'recentServers': return normalizeRecent(value);
    // [] = spell checking off; absent = follow the system languages.
    case 'spellLanguages':
      return Array.isArray(value) && value.length <= 3 && value.every((l) => typeof l === 'string' && SPELL_LANG.test(l))
        ? [...new Set(value)] : undefined;
    case 'proxy': return normalizeProxy(value) || undefined;
    default: return undefined;
  }
}

function normalizeRecent(list) {
  if (!Array.isArray(list)) return undefined;
  const out = [];
  for (const raw of list) {
    const url = normalizeServerUrl(raw);
    if (url && !out.includes(url)) out.push(url);
    if (out.length >= MAX_RECENT) break;
  }
  return out;
}

// Puts a server at the top of the recent list.
function addRecent(list, url) {
  const norm = normalizeServerUrl(url);
  const current = normalizeRecent(list) || [];
  if (!norm) return current;
  return [norm, ...current.filter((u) => u !== norm)].slice(0, MAX_RECENT);
}

// A SOCKS5 proxy: a host name, an IPv4 address or a bracketed IPv6 address,
// and a port. Anything else (credentials, schemes, spaces, rule separators that
// could smuggle a second proxy rule) is refused.
const PROXY_HOST = /^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*|\[[0-9a-f:.]{2,45}\])$/i;
function normalizeProxy(value) {
  if (!value || typeof value !== 'object' || Array.isArray(value)) return null;
  if (value.mode === 'direct') return Object.keys(value).length === 1 ? { mode: 'direct' } : null;
  if (value.mode !== 'socks5') return null;
  const host = typeof value.host === 'string' ? value.host.trim().toLowerCase() : '';
  const port = value.port;
  if (!host || host.length > 253 || !PROXY_HOST.test(host) || !Number.isInteger(port) || port < 1 || port > 65535) return null;
  if (host.startsWith('[') && isIP(host.slice(1, -1)) !== 6) return null;
  // Match Chromium's canonical host in both the proxy and DNS rules. Invalid
  // numeric hosts must never reach Chromium's proxy-rule parser.
  try { return { mode: 'socks5', host: new URL(`http://${host}`).hostname, port }; }
  catch { return null; }
}

// Chromium proxy rules for a normalized proxy setting.
function proxyConfig(proxy) {
  if (!proxy || proxy.mode !== 'socks5') return { mode: 'system' };
  return { mode: 'fixed_servers', proxyRules: `socks5://${proxy.host}:${proxy.port}`, proxyBypassRules: '<-loopback>' };
}

// A stable key for "which proxy": '' for none, else "host:port".
function proxyKey(value) {
  const p = normalizeProxy(value);
  return p && p.mode === 'socks5' ? `${p.host}:${p.port}` : '';
}

// Chromium host-resolver rules that go with a SOCKS5 proxy. SOCKS5 resolves
// the names of proxied requests remotely, but Chromium still resolves some
// names itself (dns-prefetch and preconnect hints, anything that bypasses the
// proxy), which would show the local DNS server every host name. With these
// rules every local lookup fails, except the proxy itself and loopback names
// which can be resolved locally without DNS. The proxy host is validated by
// normalizeProxy, so it cannot inject a rule separator.
function hostResolverRules(value) {
  const p = normalizeProxy(value);
  if (!p || p.mode !== 'socks5') return null;
  const hosts = new Set(['localhost', '127.0.0.1', '::1', '[::1]', p.host]);
  if (p.host.startsWith('[')) hosts.add(p.host.slice(1, -1));
  return ['MAP * ~NOTFOUND', ...[...hosts].map((h) => `EXCLUDE ${h}`)].join(', ');
}

// Is Do Not Disturb on at `now`?
function dndActive(until, now = Date.now()) {
  return until === -1 || (Number.isSafeInteger(until) && until > now);
}

// The next 8:00 local time after `now` ("until tomorrow morning").
function nextMorning(now = Date.now()) {
  const d = new Date(now);
  d.setHours(8, 0, 0, 0);
  if (d.getTime() <= now) d.setDate(d.getDate() + 1);
  return d.getTime();
}

// Spell-check languages for a preference: the chosen ones still available, or
// (no choice) the system's preferred languages matched against what is
// available, exactly or by base language, falling back to US English.
function spellLanguagesFor(choice, preferred, available) {
  const avail = Array.isArray(available) ? available : [];
  if (Array.isArray(choice)) return choice.filter((l) => avail.includes(l));
  const out = [];
  for (const raw of Array.isArray(preferred) ? preferred : []) {
    if (typeof raw !== 'string') continue;
    const lang = raw.replace('_', '-');
    const base = lang.split('-')[0].toLowerCase();
    const hit = avail.find((a) => a.toLowerCase() === lang.toLowerCase()) ||
      avail.find((a) => a.toLowerCase() === base) || avail.find((a) => a.toLowerCase().startsWith(base + '-'));
    if (hit && !out.includes(hit)) out.push(hit);
    if (out.length >= 3) break;
  }
  if (!out.length && avail.includes('en-US')) out.push('en-US');
  return out;
}

function legacyUrl(raw) {
  if (typeof raw !== 'string' || raw.length > 4096) return '';
  try {
    const url = new URL(raw);
    return url.protocol === 'http:' && !url.username && !url.password ? url.origin + url.pathname : '';
  } catch { return ''; }
}

// Exclusive temporary file in the same directory: readers see old or new JSON.
function saveConfig(file, value) {
  const tmp = `${file}.${randomUUID()}.tmp`;
  let fd, created = false;
  try {
    fd = fs.openSync(tmp, 'wx', 0o600);
    created = true;
    fs.writeFileSync(fd, JSON.stringify(value, null, 2));
    fs.fsyncSync(fd);
    fs.closeSync(fd);
    fd = undefined;
    fs.renameSync(tmp, file);
    return true;
  } catch (err) {
    console.error('[settings] could not save', file, err.code || err.message);
    return false;
  } finally {
    if (fd !== undefined) { try { fs.closeSync(fd); } catch {} }
    if (created) { try { fs.unlinkSync(tmp); } catch {} }
  }
}

function topFrame(event, expected) {
  try {
    if (!expected || expected.isDestroyed() || event?.sender !== expected) return null;
    const frame = event.senderFrame;
    return frame && frame === expected.mainFrame && !frame.parent ? frame : null;
  } catch { return null; }
}

function appFrameOrigin(event, expected, inApp) {
  try {
    const frame = topFrame(event, expected);
    const url = frame && webUrl(frame.url);
    return url && url.origin === frame.origin && inApp(url.href) ? url.origin : null;
  } catch { return null; }
}

const PERMISSIONS = new Set(['clipboard-sanitized-write', 'fullscreen']);
function allowPermission(wc, expected, permission, details, inApp, requestingOrigin) {
  try {
    if (!PERMISSIONS.has(permission) || !wc || wc !== expected || details?.isMainFrame !== true) return false;
    const current = appFrameOrigin({ sender: wc, senderFrame: wc.mainFrame }, expected, inApp);
    const requested = webUrl(details.requestingUrl);
    if (!current || !requested || requested.origin !== current || !inApp(requested.href)) return false;
    return requestingOrigin === undefined || webUrl(requestingOrigin)?.origin === current;
  } catch { return false; }
}

const UNSAFE_DISPLAY = /[\u0000-\u001f\u007f-\u009f\u061c\u200e\u200f\u2028\u2029\u202a-\u202e\u2066-\u2069]/g;
const displayText = (text, limit) => text.slice(0, limit).replace(/[\uD800-\uDBFF]$/, '').replace(UNSAFE_DISPLAY, ' ');
const boundedString = (s, max) => typeof s === 'string' && s.length > 0 && s.length <= max;
function notificationInput(title, body, meta) {
  if ((title !== undefined && typeof title !== 'string') || (body !== undefined && typeof body !== 'string')) return null;
  let locator = null;
  if (meta && typeof meta === 'object' && !Array.isArray(meta) && boundedString(meta.conn_id, 256) && boundedString(meta.target, 512)) {
    locator = { conn_id: meta.conn_id, target: meta.target };
    if (Number.isFinite(meta.ts) && meta.ts > 0) locator.ts = meta.ts;
    if (boundedString(meta.from, 256)) locator.from = meta.from;
  }
  return { title: displayText(title || 'CryptIRC', 128), body: displayText(body || '', 512), meta: locator };
}

function unreadCount(value) {
  return Number.isSafeInteger(value) && value >= 0 ? Math.min(value, 9999) : null;
}

// Limits actions a page can trigger without a user gesture (external opens,
// downloads): at most `burst` within `windowMs`, and none closer than `minGapMs`
// to the previous one. Returns a function that records and allows an action, or
// returns false without recording it.
function rateLimiter({ minGapMs = 0, burst, windowMs }, now = Date.now) {
  let times = [];
  return () => {
    const t = now();
    // Entries "in the future" (the clock went back) are dropped, not kept forever.
    times = times.filter((x) => x <= t && t - x < windowMs);
    if (times.length >= burst || (times.length && t - times[times.length - 1] < minGapMs)) return false;
    times.push(t);
    return true;
  };
}

// The web origin a download comes from: an http(s) URL, or a blob: URL minted
// by an http(s) page. data:, file: and anything else have no trusted origin.
function downloadOrigin(raw) {
  if (typeof raw !== 'string') return null;
  const url = webUrl(/^blob:/i.test(raw) ? raw.slice(5) : raw);
  return url ? url.origin : null;
}

// Every hop of the download (redirects included) must be served by the app.
function downloadAllowed(urls, isAppOrigin) {
  try {
    const list = Array.isArray(urls) ? urls : [urls];
    return list.length > 0 && list.every((u) => { const o = downloadOrigin(u); return !!o && isAppOrigin(o); });
  } catch { return false; }
}

module.exports = { SERVER_URL_HELP, webUrl, isPasteUrl, normalizeServerUrl, loadConfig, saveConfig, readProfileFile,
  topFrame, appFrameOrigin, allowPermission, notificationInput, unreadCount,
  rateLimiter, downloadOrigin, downloadAllowed,
  PREF_KEYS, MAX_RECENT, pref, normalizePref, normalizeRecent, addRecent, normalizeProxy, proxyConfig, proxyKey, hostResolverRules,
  dndActive, nextMorning, spellLanguagesFor };
