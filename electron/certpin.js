'use strict';
// Trust-on-first-use certificate pins for self-hosted servers on a LAN (or on
// this computer) whose certificate no authority vouches for, e.g. the installer's
// self-signed certificate. main.js decides WHEN a host may use this (LAN/local
// hosts only); this module only remembers and compares certificates. It has no
// Electron dependency, so it can be tested with plain Node.
//
// A pin is per host AND port ("192.168.1.5:443"): two services on one machine
// may well have different certificates. It records the SHA-256 of the
// certificate's public key (SPKI) and of the whole certificate. A connection
// matches when the public key is the same, so a certificate re-issued with the
// same key (new expiry, new name) still matches; a TLS handshake proves the
// server holds that key's private half, which an impostor does not.

const crypto = require('crypto');
const fs = require('fs');

const STORE_VERSION = 1;
// Certificate-supplied text (subject, issuer) is shown to the user next to the
// fingerprint. Strip what could fake extra lines or reorder text — C0/C1
// controls (CR/LF included), the Unicode line/paragraph separators and the bidi
// marks/overrides/isolates — then collapse whitespace and cap the length.
const UNSAFE_TEXT = /[\u0000-\u001f\u007f-\u009f\u061c\u200e\u200f\u2028\u2029\u202a-\u202e\u2066-\u2069]/g;
function cleanText(v, max = 120) {
  const t = String(v == null ? '' : v).replace(UNSAFE_TEXT, ' ').replace(/\s+/g, ' ').trim();
  return t.length > max ? t.slice(0, max - 1) + '…' : t;
}

// "host:port" for a URL; the default port is filled in, so https://h/ and
// wss://h/ share a pin. IPv6 literals keep their brackets ("[::1]:443").
function hostKey(u) {
  let x;
  try { x = new URL(String(u)); } catch { return null; }
  if (!x.hostname) return null;
  const port = x.port || ((x.protocol === 'http:' || x.protocol === 'ws:') ? '80' : '443');
  return `${x.hostname.toLowerCase()}:${port}`;
}

// The host part of a hostKey.
function keyHost(key) {
  const i = String(key).lastIndexOf(':');
  return i > 0 ? key.slice(0, i) : String(key);
}

// What we remember about a certificate (Electron's Certificate structure:
// data = PEM, fingerprint = "sha256/<base64>", subjectName/issuerName = CNs,
// validStart/validExpiry = seconds). sha256 is the "AB:CD:…" form that
// `openssl x509 -noout -fingerprint -sha256` prints, so a user can compare it.
// When the PEM cannot be parsed, Electron's own fingerprint is used, and spki
// stays empty (then only the exact certificate matches).
function certIdentity(cert) {
  const c = cert || {};
  const id = {
    sha256: '',
    spki: '',
    subject: cleanText(c.subjectName),
    issuer: cleanText(c.issuerName),
    validStart: Number(c.validStart) || 0,
    validExpiry: Number(c.validExpiry) || 0,
  };
  try {
    const x = new crypto.X509Certificate(String(c.data || ''));
    id.sha256 = x.fingerprint256;
    id.spki = crypto.createHash('sha256')
      .update(x.publicKey.export({ type: 'spki', format: 'der' })).digest('base64');
    if (!id.subject) id.subject = cleanText(x.subject.replace(/\n/g, ', '));
    if (!id.issuer) id.issuer = cleanText(x.issuer.replace(/\n/g, ', '));
  } catch {
    id.sha256 = typeof c.fingerprint === 'string' ? c.fingerprint : '';
  }
  return id;
}

// Does this certificate match the pin? Public key first; the whole-certificate
// fingerprint only when either side has no public-key hash.
function matchPin(pin, id) {
  if (!pin || !id) return false;
  if (pin.spki && id.spki) return pin.spki === id.spki;
  return !!pin.sha256 && pin.sha256 === id.sha256;
}

function emptyStore() { return { version: STORE_VERSION, pins: Object.create(null) }; }

// Older profiles may contain migration metadata. Read only remembered pins;
// an absent or unreadable store never grants trust without a prompt.
function loadStore(file) {
  const out = emptyStore();
  try {
    const d = JSON.parse(fs.readFileSync(file, 'utf8'));
    if (d?.version === STORE_VERSION && d.pins && typeof d.pins === 'object' && !Array.isArray(d.pins)) {
      for (const [key, pin] of Object.entries(d.pins)) {
        if (!/^\S+:\d+$/.test(key) || !pin || typeof pin !== 'object') continue;
        if ((typeof pin.spki === 'string' && pin.spki) || (typeof pin.sha256 === 'string' && pin.sha256)) out.pins[key] = pin;
      }
    }
  } catch (err) {
    if (err.code !== 'ENOENT') console.error('[cert] could not read', file, err.code || err.message);
  }
  return out;
}

function pinRecord(id) {
  return {
    spki: id.spki, sha256: id.sha256, subject: cleanText(id.subject), issuer: cleanText(id.issuer),
    validExpiry: id.validExpiry, pinnedAt: new Date().toISOString(),
  };
}

module.exports = {
  cleanText, hostKey, keyHost, certIdentity, matchPin, loadStore, pinRecord,
};
