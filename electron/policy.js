'use strict';

const fs = require('node:fs');
const { randomUUID } = require('node:crypto');

const SERVER_URL_HELP = 'Use HTTPS. Plain HTTP is for local development only: localhost, 127.0.0.1, or [::1].';
const LOOPBACK_HTTP = /^http:\/\/(?:localhost|127\.0\.0\.1|\[::1\])(?::\d+)?(?:[/?#]|$)/i;

function webUrl(raw) {
  if (typeof raw !== 'string' || raw.length > 4096) return null;
  const text = raw.trim();
  if (!/^https?:\/\//i.test(text) || /[\\\u0000-\u001f\u007f]/.test(text)) return null;
  try {
    const url = new URL(text);
    if (!url.hostname || url.username || url.password) return null;
    if (url.protocol === 'http:' && !LOOPBACK_HTTP.test(text)) return null;
    return url.protocol === 'https:' || url.protocol === 'http:' ? url : null;
  } catch { return null; }
}

function normalizeServerUrl(raw) {
  const url = webUrl(raw);
  if (!url) return null;
  if (!url.pathname.endsWith('/')) url.pathname += '/';
  return url.href;
}

// Only a missing settings file or one with no custom URL is a default profile.
function loadConfig(file) {
  let cfg;
  try { cfg = JSON.parse(fs.readFileSync(file, 'utf8')); }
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
  if (hasUrl) {
    const url = normalizeServerUrl(cfg.url);
    if (!url) {
      // Only prefill a simple legacy HTTP URL; don't render arbitrary corrupt data.
      return { kind: 'blocked', config: {}, previousUrl: legacyUrl(cfg.url) };
    }
    cfg.url = url;
  }
  // A syntactically valid but unrecognized settings object is not evidence
  // that the user picked the hosted default. Custom valid URLs can still be
  // used when unrelated layout settings need to be discarded.
  if (!hasUrl && Object.keys(cfg).some((key) => !['bounds', 'isMaximized', 'zoomLevel'].includes(key))) {
    return { kind: 'damaged', config: {} };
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
  return { kind: 'valid', config: cfg };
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

module.exports = { SERVER_URL_HELP, webUrl, normalizeServerUrl, loadConfig, saveConfig,
  topFrame, appFrameOrigin, allowPermission, notificationInput, unreadCount,
  rateLimiter, downloadOrigin, downloadAllowed };
