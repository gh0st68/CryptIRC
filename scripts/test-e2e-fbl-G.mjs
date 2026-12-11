// FBL group G: "safety phrase, key rotation and crypto hygiene".
//   FBL-1-1 (= FBL-8-1)  the safety phrase was 96 bits of ONE hash over both identities
//   FBL-3-4 (+ FBL-8-2)  the master key and the recovery code could never be changed
//   FBL-8-3              identity private keys stayed exportable on the page that made them
//   FBL-8-4              the vendored ML-KEM bundle: header incomplete, file not pinned
//
// Offline: the shipped static/e2e.js runs whole in a node vm against an in-memory stand-in
// for the server (it answers the E2E storage requests the way src/e2e.rs and
// src/e2e_rekey.rs do; a test can make it lie, lose answers, or stop), with disposable
// WebCrypto keys. No server, browser, network or user data.
// The tests under "After the merge with groups D, E and F" check the key change against
// what those groups added: prekey rotation and the kept keys of skipped lines (D), the
// sealed reload draft (E), the list of protected chats (F).
// Usage: node scripts/test-e2e-fbl-G.mjs [static dir] [path/to/older/e2e.js]
// (the first argument lets the same checks run against the tree before the fix, to show
// what they catch; with a second one, the tests at the end run that older engine, e.g. the
// one of 0.5.49, as another device of the account).
import assert from 'node:assert/strict';
import { createHash, webcrypto } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import vm from 'node:vm';

const STATIC = process.argv[2] ? new URL(process.argv[2].replace(/\/?$/, '/'), 'file://' + process.cwd() + '/') : new URL('../static/', import.meta.url);
const read = name => readFileSync(new URL(name, STATIC), 'utf8');
const ENGINE = read('e2e.js'), APP = read('app.js'), MLKEM = read('pq-mlkem.js'), INDEX = read('index.html');
const OLDER = process.argv[3] ? readFileSync(process.argv[3], 'utf8') : null;
const subtle = webcrypto.subtle;
const NET = '0f7e3c1a-1111-4222-8333-944455556666';
const USER = 'alice';
const te = new TextEncoder(), td = new TextDecoder();
const rand = n => webcrypto.getRandomValues(new Uint8Array(n));
const b64 = bytes => Buffer.from(bytes).toString('base64');
const unb64 = s => new Uint8Array(Buffer.from(s, 'base64'));
const sha256hex = s => createHash('sha256').update(s).digest('hex');
const plain = v => JSON.parse(JSON.stringify(v));
const sleep = ms => new Promise(r => setTimeout(r, ms));
const until = async (fn, ms = 4000) => { for (let i = 0; i < ms / 10 && !fn(); i++) await sleep(10); return !!fn(); };

// ── Sealed records, made the way the browser makes them ──────────────────────────────────
const blobAad = ctx => te.encode(`CryptIRC-E2E-BLOB-v3\n${ctx}`);
const aesKey = raw => raw instanceof Uint8Array ? subtle.importKey('raw', raw, { name: 'AES-GCM' }, false, ['encrypt', 'decrypt']) : raw;
async function gcm(key, pt, aad) {
  const iv = rand(12);
  return Buffer.concat([iv, new Uint8Array(await subtle.encrypt({ name: 'AES-GCM', iv, additionalData: aad }, await aesKey(key), pt))]);
}
async function ungcm(key, data, aad) {
  return new Uint8Array(await subtle.decrypt({ name: 'AES-GCM', iv: data.slice(0, 12), additionalData: aad }, await aesKey(key), data.slice(12)));
}
const bytesOf = v => v instanceof Uint8Array ? v : te.encode(typeof v === 'string' ? v : JSON.stringify(v));
const sealV3 = async (master, ctx, v) => 'e2e3.' + b64(await gcm(master, bytesOf(v), blobAad(ctx)));
const openV3 = async (master, ctx, blob) => td.decode(await ungcm(master, unb64(blob.slice(5)), blobAad(ctx)));
const opens = async (master, ctx, blob) => { try { await openV3(master, ctx, blob); return true; } catch (_) { return false; } };
const sess = name => 'session\n' + name, chan = name => 'chan\n' + name, floorCtx = 'signal-session-floor\n' + USER;
const newCode = () => b64(rand(32)).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');

// A scratch engine for the helpers that make keyrings, identities and fingerprints.
function scratch(engine = ENGINE, kem = false) {
  const context = vm.createContext({ crypto: webcrypto, TextEncoder, TextDecoder, Uint8Array, atob, btoa,
    console: { log() {}, warn() {}, error() {} }, currentUser: USER, setTimeout: () => 0, clearTimeout: () => {},
    localStorage: { getItem: () => null, setItem() {}, removeItem() {} } });
  context.window = context;
  if (kem) vm.runInContext(MLKEM, context);
  vm.runInContext(engine, context);
  return context;
}
const tools = scratch();
const constant = name => vm.runInContext(`typeof ${name} === 'undefined' ? undefined : ${name}`, tools);
const FIXED = typeof tools.safetyPhraseV3 === 'function';   // only used to word messages, never to pass a check
async function makeIdentity() {
  const dhKeyPair = await subtle.generateKey({ name: 'ECDH', namedCurve: 'P-256' }, true, ['deriveKey', 'deriveBits']);
  const signKeyPair = await subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign', 'verify']);
  const json = JSON.stringify(await tools.exportIdentityKeys({ dhKeyPair, signKeyPair }));
  const pub = [await tools.exportPub(dhKeyPair.publicKey, 'ECDH'), await tools.exportPub(signKeyPair.publicKey, 'ECDSA')];
  return { json, pub, keys: { dhKeyPair, signKeyPair }, idfp: await tools.e2eLegacyIdentityFingerprint(...pub), fp: await tools.computeIdentityFingerprint(...pub) };
}
const makeSession = (epoch, extra = {}) => ({ RK: b64(rand(32)), CKs: b64(rand(32)), CKr: null, Ns: 3, Nr: 0, PN: 0,
  DHs: { pub: b64(rand(65)), priv: {} }, DHr: b64(rand(65)), isInitiator: true, epoch, ...extra });

// ── The account as the server stores it ──────────────────────────────────────────────────
// Sealed-data writes, the key change and the remembered-browser list follow src/e2e.rs,
// src/e2e_rekey.rs and src/main.rs. `faults` lets a test lose answers or stop the server.
const SEALED_WRITES = new Set(['e2e_store_identity', 'e2e_publish_bundle', 'e2e_add_otpks', 'e2e_publish_pq_prekey', 'e2e_store_session',
  'e2e_commit_session', 'e2e_close_session', 'e2e_delete_session', 'e2e_store_channel_key', 'e2e_delete_channel_key', 'e2e_store_keyring',
  'e2e_rewrap_blob', 'e2e_device_register', 'e2e_prekeys_update']);
function makeServer(store) {
  const s = { keyring: { blob: '', migrated: false }, rot: 0, identity: '', floor: '', sessions: new Map(), channels: new Map(),
    devices: new Map(), revoked: new Set(), writes: [], refused: [], frames: [], clients: new Set(), rekey: null, faults: {}, ...store };
  const live = () => [
    ...(s.identity ? [['identity', 'identity', '', s.identity]] : []),
    ...(s.floor ? [['floor', 'floor', '', s.floor]] : []),
    ...[...s.sessions].map(([name, blob]) => ['s:' + name, 'session', name, blob]),
    ...[...s.channels].map(([name, blob]) => ['c:' + name, 'channel', name, blob]),
  ].map(([id, kind, name, blob]) => ({ id, kind, name, rev: sha256hex(blob), len: blob.length, blob }));
  const entry = ({ blob, ...e }) => e;
  const keyed = () => [...s.channels].filter(([, blob]) => blob !== 'e2e3.').map(([name]) => name);   // not the "turned off here" markers
  const put = (id, blob) => {
    if (id === 'identity') s.identity = blob; else if (id === 'floor') s.floor = blob;
    else (id.startsWith('s:') ? s.sessions : s.channels).set(id.slice(2), blob);
  };
  const broadcast = ev => { for (const deliver of s.clients) deliver(ev); };
  s.snapshot = () => JSON.stringify([s.keyring, s.rot, s.identity, s.floor, [...s.sessions], [...s.channels]]);
  s.handle = async (m, reply) => {
    s.frames.push(m);
    if (s.faults.stopped) return;
    if (s.faults.before) await s.faults.before(m);
    if (s.faults.stopped || s.faults.silent?.(m)) return;
    // After a key change only a page that names the current keyring writes sealed data.
    if (SEALED_WRITES.has(m.type) && s.rot > 0 && m.kr !== sha256hex(s.keyring.blob)) {
      s.refused.push(m);
      if (m.type === 'e2e_commit_session' || (m.type === 'e2e_store_session' && m.req))
        reply({ type: 'e2e_session_committed', partner: m.partner, req: m.req, ok: false, storage_retry: false, identity_changed: true });
      if (m.type === 'e2e_close_session') reply({ type: 'e2e_session_closed', partner: m.partner, req: m.req, ok: false, identity_changed: true });
      if (m.type === 'e2e_prekeys_update') reply({ type: 'e2e_prekeys_updated', req: m.req, ok: false });
      return reply({ type: 'error', message: 'E2E: this account\'s recovery code was changed on another device. Reload CryptIRC on this device, then enter the new recovery code.' });
    }
    const write = () => s.writes.push(m);
    switch (m.type) {
      // (Like the server: no keyring is handed out while a decided change is unfinished.)
      case 'e2e_load_keyring': if (s.finish && s.faults.unfinished) return;
        return reply({ type: 'e2e_keyring', blob: s.keyring.blob, migrated: s.keyring.migrated, has_identity: !!s.identity,
        needs_legacy: false, peers: [...s.sessions.keys()].filter(p => !p.startsWith('__')), channels: keyed(), pq_prekey: !!s.bundle?.pq_prekey });
      case 'e2e_store_keyring': {
        write();
        if ((m.expect || '') !== s.keyring.blob && m.blob !== s.keyring.blob)
          return reply({ type: 'e2e_keyring_stored', migrated: s.keyring.migrated, conflict: true, blob: s.keyring.blob });
        if (s.keyring.blob && s.keyring.blob !== m.blob && unb64(JSON.parse(atob(s.keyring.blob.slice(5))).w).length === 60)
          return reply({ type: 'error', message: 'E2E store keyring: E2E keyring replacement needs a key change' });
        s.keyring = { blob: m.blob, migrated: s.keyring.migrated || !!m.migrated };
        return reply({ type: 'e2e_keyring_stored', migrated: s.keyring.migrated, conflict: false });
      }
      case 'e2e_load_identity': return reply({ type: 'e2e_identity_blob', blob: s.identity });
      case 'e2e_store_identity': write(); if (m.expect === undefined || m.expect === s.identity) s.identity = m.blob; return;
      case 'e2e_list_sessions': return reply({ type: 'e2e_session_list', partners: [...s.sessions.keys()] });
      case 'e2e_load_session': return reply({ type: 'e2e_session', partner: m.partner, req: m.req, blob: s.sessions.get(m.partner) || '',
        ...(m.with_floor ? { floor_blob: s.floor } : {}) });
      case 'e2e_store_session': case 'e2e_commit_session': {
        write();
        const cur = s.sessions.get(m.partner) || '';
        if (m.expect !== undefined && m.expect !== (cur ? sha256hex(cur) : ''))
          return m.req && reply({ type: 'e2e_session_committed', req: m.req, partner: m.partner, conflict: cur });
        s.sessions.set(m.partner, m.blob);
        return m.req && reply({ type: 'e2e_session_committed', req: m.req, partner: m.partner, ok: true });
      }
      case 'e2e_delete_session': write(); s.sessions.delete(m.partner); return;
      case 'e2e_list_channel_keys': return reply({ type: 'e2e_channel_list', channels: keyed(), req: m.req });
      case 'e2e_load_channel_key': return reply({ type: 'e2e_channel_key', channel: m.channel, blob: s.channels.get(m.channel) || '', req: m.req });
      case 'e2e_store_channel_key': write(); s.channels.set(m.channel, m.blob); return;
      case 'e2e_delete_channel_key': write(); s.channels.delete(m.channel); return;
      case 'e2e_publish_bundle': write(); s.bundle = m.bundle; return;
      // ── remembered browsers (src/e2e_devices.rs) ──
      case 'e2e_device_register': {
        if (s.revoked.has(m.id)) return reply({ type: 'e2e_device_status', id: m.id, ok: false });
        if (!s.devices.has(m.id)) s.devices.set(m.id, b64(rand(32)));
        return reply({ type: 'e2e_device_status', id: m.id, ok: true, secret: s.devices.get(m.id) });
      }
      case 'e2e_device_secret': return reply(s.devices.has(m.id) ? { type: 'e2e_device_secret', id: m.id, ok: true, secret: s.devices.get(m.id) }
        : { type: 'e2e_device_secret', id: m.id, ok: false });
      case 'e2e_device_list': return reply({ type: 'e2e_device_list', devices: [...s.devices.keys()].map(id => ({ id, label: 'Browser', created: 1, last_seen: 1 })) });
      case 'e2e_device_revoke': {
        const gone = [...s.devices.keys()].filter(id => m.id ? id === m.id : id !== m.keep);
        for (const id of gone) { s.devices.delete(id); s.revoked.add(id); }
        return broadcast({ type: 'e2e_device_revoked', ...(m.id ? { id: m.id } : {}), ...(m.keep ? { keep: m.keep } : {}), count: gone.length });
      }
      // ── the key change (src/e2e_rekey.rs) ──
      case 'e2e_rekey_begin': {
        const final = s.keyring.blob.startsWith('e2k3.') && unb64(JSON.parse(atob(s.keyring.blob.slice(5))).w).length === 60;
        if (m.expect !== s.keyring.blob || !final || !s.keyring.migrated || live().some(e => !e.blob.startsWith('e2e3.')))
          return reply({ type: 'e2e_rekey_begun', ok: false, error: 'refused' });
        s.rekey = { token: b64(rand(16)), keyring: s.keyring.blob, staged: new Map() };
        return reply({ type: 'e2e_rekey_begun', ok: true, token: s.rekey.token, entries: live().map(entry) });
      }
      case 'e2e_rekey_get': {
        if (!s.rekey || m.token !== s.rekey.token) return reply({ type: 'e2e_rekey_blobs', token: m.token, ok: false, blobs: [] });
        const now = new Map(live().map(e => [e.id, e.blob]));
        // Like the real server, an answer holds only so much: the rest is asked for again.
        const blobs = m.ids.filter(id => now.has(id)).slice(0, s.faults.perAnswer || 1000).map(id => [id, now.get(id)]);
        return reply({ type: 'e2e_rekey_blobs', token: m.token, ok: true, blobs });
      }
      case 'e2e_rekey_put': {
        const ok = !!s.rekey && m.token === s.rekey.token && m.items.every(i => /^[0-9a-f]{64}$/.test(i.expect) &&
          (i.blob === undefined || (typeof i.blob === 'string' && i.blob.startsWith('e2e3.') && i.blob.length > 5)));
        if (ok) for (const i of m.items) s.rekey.staged.set(i.id, { expect: i.expect, blob: i.blob });
        return reply({ type: 'e2e_rekey_stored', token: m.token, ok, count: ok ? m.items.length : 0 });
      }
      case 'e2e_rekey_commit': {
        const done = fields => reply({ type: 'e2e_rekey_done', token: m.token, ...fields });
        if (!s.rekey || m.token !== s.rekey.token) return done({ ok: false, error: 'no key change in progress' });
        if (s.keyring.blob !== m.expect || s.keyring.blob !== s.rekey.keyring) return done({ ok: false, conflict: true });
        const stale = live().filter(e => s.rekey.staged.get(e.id)?.expect !== e.rev);
        if (stale.length) return done({ ok: false, stale: stale.map(entry) });
        for (const e of live()) { const staged = s.rekey.staged.get(e.id); if (staged.blob) put(e.id, staged.blob); }
        const count = s.devices.size;
        const told = () => { broadcast({ type: 'e2e_key_changed', revision: sha256hex(m.keyring) }); broadcast({ type: 'e2e_device_revoked', count: 0 }); };
        // A storage fault after the point of no return: the records are moved, the keyring
        // is not yet; the server finishes later (s.finish) and says "decided, not finished".
        if (s.faults.unfinished) {
          s.finish = () => { s.keyring = { blob: m.keyring, migrated: true }; s.rot++; s.commits = (s.commits || 0) + 1; };
          s.rekey = null;
          return done({ ok: false, pending: true });
        }
        s.keyring = { blob: m.keyring, migrated: true };
        s.rot++; s.rekey = null; s.commits = (s.commits || 0) + 1;
        for (const id of s.devices.keys()) s.revoked.add(id);
        s.devices.clear();
        told();
        if (!s.faults.loseCommitAnswer) done({ ok: true });
        return broadcast({ type: 'e2e_identity_moved', revision: sha256hex(s.identity) });
      }
      case 'e2e_rekey_abort': if (s.rekey && m.token === s.rekey.token) s.rekey = null; return;
      // ── prekey upkeep (src/e2e.rs: prekey_status, update_prekeys), on an account a test
      //    gave published prekeys (publishPrekeys); otherwise not answered, as before ──
      case 'e2e_publish_pq_prekey':
        if (s.upkeep && s.bundle && m.id_hash === sha256hex(s.identity) && s.sessions.has('__pqspk__' + m.prekey.key_id)) { write(); s.bundle.pq_prekey = m.prekey; }
        return;
      case 'e2e_prekey_status': {
        if (!s.upkeep) return;
        const ids = prefix => [...s.sessions.keys()].filter(n => n.startsWith(prefix) && /^\d+$/.test(n.slice(prefix.length)))
          .map(n => Number(n.slice(prefix.length))).sort((x, y) => x - y);
        return reply({ type: 'e2e_prekey_status', req: m.req, ok: true, alias: s.sessions.get('__spk__') || '',
          spk_id: s.bundle ? s.bundle.signed_prekey.key_id : null, ...(s.bundle ? { spk_pub: s.bundle.signed_prekey.public_key } : {}),
          pq_id: s.bundle?.pq_prekey ? s.bundle.pq_prekey.key_id : null, spk_slots: ids('__spk__'), pq_slots: ids('__pqspk__'), legacy: [],
          now: Date.now() + (s.clockAhead || 0) });
      }
      case 'e2e_prekeys_update': {
        if (!s.upkeep) return;
        write();
        const answer = fields => reply({ type: 'e2e_prekeys_updated', req: m.req, ok: false, ...fields });
        const current = s.sessions.get('__spk__') || '';
        // The identity record the page read must be the stored one (it changes with a key change).
        if (m.id_hash !== sha256hex(s.identity) || !s.bundle || !String(m.alias).startsWith('e2e3.')) return answer({});
        if (current !== m.alias && m.expect !== (current ? sha256hex(current) : '')) return answer({ conflict: true });
        if (m.keep && !s.sessions.has('__spk__' + m.keep.id)) s.sessions.set('__spk__' + m.keep.id, m.keep.blob);
        if (m.rotate) {
          const r = m.rotate, spk = '__spk__' + r.signed_prekey.key_id, pq = r.pq_prekey ? '__pqspk__' + r.pq_prekey.key_id : null;
          if ((!r.pq_prekey && s.bundle.pq_prekey) || (s.sessions.has(spk) && s.sessions.get(spk) !== r.spk_blob) ||
              (pq && s.sessions.has(pq) && s.sessions.get(pq) !== r.pq_blob)) return answer({});
          s.sessions.set(spk, r.spk_blob);
          if (pq) { s.sessions.set(pq, r.pq_blob); s.sessions.set('__pqspk__', r.pq_alias); s.bundle.pq_prekey = r.pq_prekey; }
          s.bundle.signed_prekey = r.signed_prekey;
        }
        for (const id of m.retire?.spk || []) if (id !== s.bundle.signed_prekey.key_id) s.sessions.delete('__spk__' + id);
        for (const id of m.retire?.pq || []) if (id !== s.bundle.pq_prekey?.key_id) s.sessions.delete('__pqspk__' + id);
        s.sessions.set('__spk__', m.alias);
        s.prekeyUpdates = (s.prekeyUpdates || 0) + 1;
        reply({ type: 'e2e_prekeys_updated', req: m.req, ok: true });
        if (m.rotate || m.retire?.spk?.length || m.retire?.pq?.length) broadcast({ type: 'e2e_prekeys_changed' });
        return;
      }
      default: return;   // prekey counts, policy, the list of protected chats, … : nothing these tests need
    }
  };
  return s;
}

// One browser: the whole engine with its own localStorage / IndexedDB stand-ins (pass the
// same `disk` again for "the same browser after a reload").
function browser(server, { user = USER, disk = { ls: new Map(), idb: new Map() }, code = null, engine = ENGINE, kem = false } = {}) {
  const notices = [], dialogs = [], prompts = [], frames = [], errors = [], timers = [];
  const b = { server, disk, notices, dialogs, prompts, frames, errors, timers, code, answerDialogs: [], answers: [], shownCode: null, closed: false };
  const localStorage = { getItem: k => disk.ls.has(k) ? disk.ls.get(k) : null, setItem: (k, v) => disk.ls.set(k, String(v)),
    removeItem: k => disk.ls.delete(k), key: i => [...disk.ls.keys()][i] ?? null, get length() { return disk.ls.size; } };
  const deliver = ev => { if (b.closed) return; if (ev.type === 'error') { context.e2eOnServerError(ev.message); return; }
    context.e2eHandleEvent(ev).catch(e => errors.push('event: ' + (e?.stack || e))); };
  const context = vm.createContext({ crypto: webcrypto, TextEncoder, TextDecoder, Uint8Array, atob, btoa, structuredClone, localStorage,
    console: { log() {}, warn() {}, error: (...a) => errors.push(a.map(String).join(' ')) },
    currentUser: user, getNick: () => user, _isServiceNick: () => false, _dmTarget: n => n,
    networks: [{ config: { id: NET, nick: user }, connected: true, nick: user }],
    setTimeout: (fn, ms) => { const t = setTimeout(fn, ms); t.unref?.(); timers.push({ fn, ms }); return t; }, clearTimeout,
    sysMsg: (_cid, _target, text) => notices.push(text), showToast: text => notices.push('toast: ' + text),
    wsend: frame => { if (b.closed) return false; frames.push(frame); Promise.resolve().then(() => server.handle(frame, deliver)); return true; },
  });
  context.window = context;
  context.__idb = disk.idb; context.__b = b;
  const run = code => vm.runInContext(code, context);
  if (kem) run(MLKEM);   // the page can make and open post-quantum prekeys
  run(engine);
  // IndexedDB: one key-value store; keys are compared by value, as IndexedDB compares arrays.
  run(`_e2eIdbOp = async (_mode, fn) => {
    const queue = [], id = key => JSON.stringify(key);
    const store = {
      get(key) { const r = {}; queue.push(() => { r.result = __idb.get(id(key)); r.onsuccess?.(); }); return r; },
      put(value, key) { queue.push(() => __idb.set(id(key), value)); },
      delete(key) { queue.push(() => __idb.delete(id(key))); },
      transaction: { abort() { throw new Error('aborted'); } },
    };
    const req = fn(store);
    while (queue.length) queue.shift()();
    return req?.result;
  };
  _e2eSys = (_t, text) => __b.notices.push(text);
  e2eSysMsg = (_t, text) => __b.notices.push(text);
  _e2eToast = text => __b.notices.push('toast: ' + text);
  _e2eStatusTarget = () => 'status';
  updateE2EIndicator = () => {};
  _e2eWs = async (msg, stillPending) => (stillPending && !stillPending()) ? false : wsend(typeof _e2eNamed === 'function' ? _e2eNamed(msg) : msg) !== false;
  _e2eIdentityDialog = async msg => { __b.dialogs.push(msg); const a = __b.answerDialogs.shift(); return a === null ? null : !!a; };
  _e2ePrompt = async (message, value) => {
    __b.prompts.push(message);
    for (const [re, answer] of __b.answers) if (re.test(message)) return typeof answer === 'function' ? answer(value, message) : answer;
    if (/Copy this E2E recovery code/.test(message)) { __b.shownCode = value; return value; }
    if (/Paste your saved E2E recovery code/.test(message)) return __b.shownCode;
    if (/Copy this NEW E2E recovery code/.test(message)) { __b.newCode = value; return value; }
    if (/Paste your saved NEW E2E recovery code/.test(message)) return __b.newCode;
    if (/Enter your CURRENT E2E recovery code/.test(message)) return __b.code;
    if (/Enter the NEW recovery code/.test(message)) return __b.code;
    if (/Enter your (E2E )?recovery code/.test(message)) return __b.code;
    return null;
  };`);
  server.clients.add(deliver);
  Object.assign(b, { context, run, E2E: context.E2E });
  // The vault unlock (the server's event), then the user's "unlock encrypted chats".
  b.vaultUnlock = async () => { context.__ev = { vault_verified: true, e2e_migrated: server.keyring.migrated };
    await run('e2eOnVaultUnlocked(__ev)'); await run('E2E._bootChain'); };
  b.unlock = async () => { await run('_e2eRunInteractive(null)'); await run('E2E._bootChain'); await settle(b); };
  b.signIn = async () => { await b.vaultUnlock(); if (!b.E2E.keyReady) await b.unlock(); else await settle(b); return b; };
  b.command = async (...args) => { context.__args = args; await run(`_e2eRunEncryptCommand(__args, ${JSON.stringify(NET)}, 'status', 'status')`); await run('E2E._bootChain'); await settle(b); };
  b.close = () => { b.closed = true; server.clients.delete(deliver); };
  b.said = re => notices.some(n => re.test(n));
  b.ready = () => b.E2E._bootPhase === 'ready' && b.E2E.keyReady && b.E2E.identityReady;
  return b;
}
// Let the writes a boot started (settings saves, bundle) reach the stand-in server.
async function settle(b) {
  for (let i = 0; i < 60; i++) {
    await sleep(5);
    if (!b.E2E._stateSaving && !b.E2E._booting) { await sleep(5); if (!b.E2E._stateSaving && !b.E2E._booting) return; }
  }
}
const identityOf = async b => plain(await b.run('_e2ePublicIdentity(E2E.identityKeys)'));
const pinOf = b => b.disk.idb.get(JSON.stringify('pin:' + USER));

// A fully upgraded account: contact "bob" pinned and verified, the chat with him on, a shared
// key for "#secret", a prekey half, a close floor, and a channel turned off on one network
// (a marker the server keeps, not sealed data).
async function account() {
  const me = await makeIdentity(), bob = await makeIdentity(), master = rand(32), code = newCode();
  const state = { v: 1, seq: 7, idfp: me.idfp, mig: 1, at: Math.floor(Date.now() / 1000) - 3600,
    trust: { bob: { fp: bob.fp, ver: true, t: 1, n: 2 } }, dm: { bob: { on: 1, n: 1 } }, ch: { '#secret': { on: 1, g: 1, n: 1 } } };
  const session = makeSession(12), chanKey = rand(32), spk = { spk_id: 4, priv: 'prekey private half' };
  const keyring = await tools._e2eWrapKeyring(master.slice(), null, code, USER, true);
  const server = makeServer({ keyring: { blob: keyring, migrated: true }, identity: await sealV3(master, 'identity', me.json),
    floor: await sealV3(master, floorCtx, '5'),
    sessions: new Map([['__state__', await sealV3(master, sess('__state__'), state)], ['bob', await sealV3(master, sess('bob'), session)],
      ['__spk__', await sealV3(master, sess('__spk__'), spk)], ['__spk__4', await sealV3(master, sess('__spk__4'), spk)]]),
    channels: new Map([['#secret', await sealV3(master, chan('#secret'), { k: b64(chanKey), g: 1 })], ['__off__marker', 'e2e3.']]) });
  return { me, bob, master, code, keyring, state, session, chanKey, spk, server };
}
// The master key a keyring holds, by its recovery code (what any holder of the code can do).
async function masterOf(keyring, code) { return (await tools._e2eUnwrapKeyring(keyring, code, USER)).k; }
const everyRecord = server => [['identity', server.identity], [floorCtx, server.floor],
  ...[...server.sessions].map(([n, blob]) => [sess(n), blob]), ...[...server.channels].filter(([, blob]) => blob !== 'e2e3.').map(([n, blob]) => [chan(n), blob])];
// Unlock a browser of the account and run the key change, answering every question.
async function changeKeys(b) {
  b.answerDialogs.push(true);
  await b.command('new-recovery-code');
  await settle(b);
  return b.newCode;
}

// ═══ FBL-1-1 ═════════════════════════════════════════════════════════════════════════════
test('FBL-1-1: each identity contributes its own 13 words (104 bits, slow hash); a replaced identity has to hit a fixed half', async () => {
  const A = await makeIdentity(), B = await makeIdentity(), X = await makeIdentity(), Y = await makeIdentity();
  const shown = async (me, them) => {   // what the first-contact line of `me` shows for `them`
    const f = scratch();
    f.E2E.identityKeys = me.keys;
    return (/Safety phrase: (.*?) —/.exec(f._e2eFirstContactLine('nick', await f._e2eFirstContactPhrase(them.pub), 'fp')) || [])[1].split(' ');
  };
  const ab = await shown(A, B), ba = await shown(B, A);
  assert.deepEqual(ab, ba, 'both sides read the same words');
  // The attack of the audit: the man in the middle gives Alice X and Bob Y, both his own
  // choice. With ONE hash over the pair he can try many X and many Y and wait for the two
  // displays to collide (about 2^48 tries per side for 96 bits). That needs Alice's display
  // to depend on X in every word. Now a fixed part of it does not depend on X at all:
  const ax = await shown(A, X), ay = await shown(A, Y);
  assert.ok(ab.length >= 26, `at least 13 words per identity (${ab.length} words shown${FIXED ? '' : ': one joint hash of 12 words'})`);
  const half = ab.length / 2, halves = p => [p.slice(0, half).join(' '), p.slice(half).join(' ')];
  const mine = halves(ab).find(h => halves(ax).includes(h) && halves(ay).includes(h));
  assert.ok(mine, 'Alice\'s own half is the same whoever is presented to her as the contact');
  assert.ok(halves(ba).includes(mine), 'and it is the half Bob must see for her');
  // So for Bob to see matching words while holding Y instead of Alice's keys, Y must hash to
  // exactly Alice's half (and X to Bob's): a second preimage on each side, not a collision.
  const bobsOfY = halves(await shown(B, Y));
  assert.ok(!bobsOfY.includes(mine), 'another identity does not give Alice\'s half');
  assert.equal(mine.split(' ').length * 8 >= 100, true, 'at least about 100 bits per side');
  // The half is the stated slow hash of that one identity (pins the construction).
  const enc = Buffer.concat(A.pub.flatMap(k => { const raw = unb64(k); return [Buffer.from([0, 0, 0, raw.length]), raw]; }));
  const key = await subtle.importKey('raw', enc, 'PBKDF2', false, ['deriveBits']);
  const rounds = constant('E2E_PHRASE_V3_ITER');
  assert.ok(rounds >= 10000, 'a deliberately slow hash');
  const bits = new Uint8Array(await subtle.deriveBits({ name: 'PBKDF2', hash: 'SHA-512', salt: te.encode('CryptIRC safety phrase v3'), iterations: rounds }, key, 104));
  assert.equal(mine, tools.bytesToMnemonic(bits).join(' '));
});

test('FBL-1-1: /encrypt verify and /encrypt trust show the new phrase, and the phrase of 0.5.49 labelled as the weaker one', async () => {
  const a = await account();
  const b = await browser(a.server, { code: a.code }).signIn();
  assert.ok(b.ready(), b.errors.join('\n') + b.notices.join('\n'));
  // A live session with bob, bound to his pinned identity.
  b.E2E.dmSessions.bob = { ...a.session, theirIdentityPub: a.bob.pub[0], theirSignPub: a.bob.pub[1] };
  const mine = await identityOf(b);
  const v3 = await b.run(`safetyPhraseV3(${JSON.stringify(mine[0])}, ${JSON.stringify(mine[1])}, ${JSON.stringify(a.bob.pub[0])}, ${JSON.stringify(a.bob.pub[1])})`);
  const v2 = await tools.safetyPhraseV2(...mine, ...a.bob.pub);
  b.notices.length = 0;
  b.context.__args = ['verify', 'bob'];
  await b.run(`_e2eRunEncryptCommand(__args, ${JSON.stringify(NET)}, 'bob', 'bob')`);
  const out = b.notices.join('\n');
  const words = v3.split(' ');
  assert.equal(words.length, 26);
  assert.ok(out.includes(words.slice(0, 13).join(' ')) && out.includes(words.slice(13).join(' ')), 'the 26 words, one half per line:\n' + out);
  assert.ok(out.indexOf(words.slice(0, 13).join(' ')) < out.indexOf(v2), 'the new phrase comes first');
  assert.match(out, /0\.5\.49 or older/, 'the 12-word phrase is labelled for contacts on an older version');
  assert.ok(out.includes(v2), 'and it is the phrase 0.5.47 to 0.5.49 show, so both versions can compare');
  assert.match(out, /weaker check/);
  assert.equal(b.E2E.trustStore.bob.verified, true, 'an existing "verified" mark stays');
  // /encrypt trust asks with the same two values.
  let asked = '';
  b.context.confirm = text => { asked = text; return false; };
  b.context.__args = ['trust', 'bob'];
  await b.run(`_e2eRunEncryptCommand(__args, ${JSON.stringify(NET)}, 'bob', 'bob')`);
  assert.ok(asked.includes(words.slice(0, 13).join(' ')) && asked.includes(v2) && /0\.5\.49 or older/.test(asked) && /weaker check/.test(asked), asked);
  // The first-contact line: the new phrase, and where to find the old one.
  const line = b.context._e2eFirstContactLine('bob', v3, 'fp');
  assert.ok(line.includes(`Safety phrase: ${v3} —`) && /If bob sees only 12 words, their CryptIRC is 0\.5\.49 or older: \/encrypt verify bob/.test(line), line);
});

// ═══ FBL-8-3 ═════════════════════════════════════════════════════════════════════════════
test('FBL-8-3: the identity keys a page generates cannot be exported once they are sealed', async () => {
  const server = makeServer({});
  const b = await browser(server).signIn();
  assert.ok(b.ready(), b.errors.join('\n') + b.notices.join('\n'));
  const keys = b.E2E.identityKeys;
  assert.equal(keys.dhKeyPair.privateKey.extractable, false, 'the DH identity key in use is not extractable');
  assert.equal(keys.signKeyPair.privateKey.extractable, false, 'the signing identity key in use is not extractable');
  await assert.rejects(subtle.exportKey('jwk', keys.signKeyPair.privateKey));
  // They are the keys that were sealed and published: the stored identity opens to them.
  const again = await browser(server, { code: b.shownCode }).signIn();
  assert.deepEqual(await identityOf(again), await identityOf(b));
  // And they work: a signature made with them verifies under the published key.
  const sig = await subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, keys.signKeyPair.privateKey, te.encode('x'));
  assert.equal(await subtle.verify({ name: 'ECDSA', hash: 'SHA-256' }, keys.signKeyPair.publicKey, sig, te.encode('x')), true);
});

// ═══ FBL-8-4 ═════════════════════════════════════════════════════════════════════════════
test('FBL-8-4: the ML-KEM bundle is pinned, and its header names every package inside', () => {
  const tag = /<script src="\/cryptirc\/pq-mlkem\.js"[^>]*>/.exec(INDEX)?.[0] || '';
  const integrity = /integrity="(sha384-[A-Za-z0-9+/=]+)"/.exec(tag)?.[1];
  assert.ok(integrity, 'index.html loads pq-mlkem.js with a Subresource Integrity hash: ' + tag);
  // The recorded hash is the hash of the file as it is: changing the file without changing
  // the recorded hash fails here (and in the browser, which then refuses to run it).
  assert.equal(integrity, 'sha384-' + createHash('sha384').update(readFileSync(new URL('pq-mlkem.js', STATIC))).digest('base64'));
  assert.ok(!integrity.includes('/cryptirc'), 'the server\'s base-path rewrite of index.html cannot touch the value');
  // Every package esbuild put in is named in the header, with what is known about it.
  const header = MLKEM.slice(0, MLKEM.indexOf('(() => {'));
  const packages = new Set([...MLKEM.matchAll(/^\s*\/\/ node_modules\/(@[^/\s]+\/[^/\s]+)\//gm)].map(m => m[1]));
  assert.ok(packages.size >= 3, [...packages].join(', '));
  for (const name of packages) assert.ok(header.includes(name), `${name} is inside the bundle and must be listed in its header`);
  for (const name of packages) assert.ok(new RegExp(name.replace('/', '\\/') + ' license:').test(header), `licence text for ${name}`);
  assert.ok(/entry\.js/.test(header), 'the wrapper that is not library code is named too');
  assert.ok(!/^\/\/ Vendored, unmodified library code bundled into one classic script/m.test(header) || /@noble\/curves/.test(header));
  // Nothing but the KEM is exposed, and the file is what the engine expects.
  const context = vm.createContext({ crypto: webcrypto, Uint8Array });
  vm.runInContext(MLKEM, context);
  assert.deepEqual(Object.keys(context.CryptIRCMLKEM), ['name', 'publicKeyBytes', 'secretKeyBytes', 'ciphertextBytes', 'sharedSecretBytes', 'keygen', 'encapsulate', 'decapsulate']);
  // The service worker serves this file network-first with a cached fallback; the page checks
  // the hash on whatever it is handed, so a stale or altered cached copy is not run.
  assert.match(read('sw.js'), /APP_SCRIPTS = \[[^\]]*'\/cryptirc\/pq-mlkem\.js'/);
});

// ═══ FBL-3-4 / FBL-8-2 ═══════════════════════════════════════════════════════════════════
test('FBL-3-4: /encrypt new-recovery-code seals every stored record with a new key; the old code no longer opens the account', async () => {
  const a = await account();
  const b = await browser(a.server, { code: a.code }).signIn();
  assert.ok(b.ready(), b.errors.join('\n') + b.notices.join('\n'));
  const before = a.server.snapshot(), identityBefore = await identityOf(b);
  const code = await changeKeys(b);
  assert.notEqual(a.server.keyring.blob, a.keyring, 'the keyring on the server was replaced:\n' + b.notices.slice(-4).join('\n'));
  assert.notEqual(a.server.snapshot(), before);
  assert.ok(code && code !== a.code, 'a new recovery code was shown');
  // The user was told what happens and had to give the current code.
  assert.match(b.dialogs[0], /Change your recovery code and encryption key\?/);
  assert.match(b.dialogs[0], /other devices and browsers are locked until you enter the new code/);
  assert.match(b.dialogs[0], /reload that page/);
  assert.match(b.dialogs[0], /What it does not do/);
  assert.ok(b.prompts.some(p => /Enter your CURRENT E2E recovery code/.test(p)));
  // The old code does not open the new keyring; the new one does, and gives another key.
  await assert.rejects(tools._e2eUnwrapKeyring(a.server.keyring.blob, a.code, USER), 'the old code no longer opens the account\'s keyring');
  const master = await masterOf(a.server.keyring.blob, code);
  // Every sealed record opens with the new key and none with the old one …
  for (const [ctx, blob] of everyRecord(a.server)) {
    assert.ok(await opens(master, ctx, blob), 'sealed with the new key: ' + ctx.replace('\n', ' '));
    assert.equal(await opens(a.master, ctx, blob), false, 'no longer opens with the old key: ' + ctx.replace('\n', ' '));
  }
  // … and holds what it held: same identity, ratchet, prekey half, channel key, floor.
  assert.equal(await openV3(master, 'identity', a.server.identity), a.me.json);
  assert.deepEqual(JSON.parse(await openV3(master, sess('bob'), a.server.sessions.get('bob'))).RK, a.session.RK);
  assert.deepEqual(JSON.parse(await openV3(master, sess('__spk__4'), a.server.sessions.get('__spk__4'))), a.spk);
  assert.deepEqual(JSON.parse(await openV3(master, chan('#secret'), a.server.channels.get('#secret'))), { k: b64(a.chanKey), g: 1 });
  assert.equal(await openV3(master, floorCtx, a.server.floor), '5');
  assert.equal(a.server.channels.get('__off__marker'), 'e2e3.', 'a record that is not sealed data is left as it is');
  const state = JSON.parse(await openV3(master, sess('__state__'), a.server.sessions.get('__state__')));
  assert.equal(state.trust.bob.fp, a.bob.fp);
  assert.equal(state.trust.bob.ver, true, 'verified contacts stay verified');
  assert.equal(state.idfp, a.me.idfp);
  assert.equal(state.mig, 1);
  assert.ok(state.seq > a.state.seq, 'the settings moved forward');
  // The new keyring says it was made by a key change (inside what the code opens).
  const pin = await tools._e2eKeyringPin(a.server.keyring.blob);
  assert.equal(pin.gen, 1);
  assert.equal(pin.upgraded, true);
  // This page works on with the new key: same identity, the chat, the contact, the channel key.
  assert.ok(b.ready(), 'the page is unlocked again: ' + b.notices.slice(-4).join('\n'));
  assert.deepEqual(await identityOf(b), identityBefore, 'contacts see no key change');
  assert.equal(b.E2E.dmSessions.bob?.RK, a.session.RK);
  assert.equal(b.E2E.trustStore.bob.verified, true);
  assert.equal(b.E2E._krDigest, sha256hex(a.server.keyring.blob));
  assert.equal(pinOf(b).digest, sha256hex(a.server.keyring.blob), 'and it pinned the new keyring');
  assert.ok(b.said(/Done\. Your NEW recovery code is active and the old one no longer opens this account/));
  assert.ok(b.said(/Enter the new code on your other devices and browsers/));
  assert.ok(b.said(/\/encrypt reset-identity/) && b.said(/\/encrypt rotate/), 'and what else to do if the old code was really taken');
  assert.deepEqual(b.errors, []);
  // What it writes from now on names the new keyring, and is taken.
  await b.run('e2eSaveState()');
  await settle(b);
  assert.deepEqual(a.server.refused, []);
  // The same browser after a reload, and a new browser: the NEW code opens everything.
  for (const disk of [b.disk, undefined]) {
    const again = await browser(a.server, { code, ...(disk ? { disk } : {}) }).signIn();
    assert.ok(again.ready(), again.errors.join('\n') + again.notices.join('\n'));
    assert.deepEqual(await identityOf(again), identityBefore);
    assert.equal(again.E2E.dmSessions.bob?.RK, a.session.RK);
    assert.equal(again.E2E.trustStore.bob.verified, true);
    await sleep(30);
    assert.ok(again.E2E.channelKeys['#secret'], 'the shared key loaded');
    assert.deepEqual(again.dialogs, [], 'no question on the way');
  }
  // A new browser with the OLD code stays locked.
  const old = await browser(a.server, { code: a.code }).signIn();
  assert.equal(old.E2E.keyReady, false);
  assert.ok(old.said(/That recovery code did not unlock/));
});

test('FBL-3-4: nothing changes before the commit: a cancelled question, a wrong code, a closed page or a lost connection leave the account as it was', async () => {
  // The user says no, or does not have what is needed.
  for (const [what, arrange, told] of [
    ['Cancel in the first question', b => { b.answerDialogs.push(false); }, /Nothing was changed/],
    ['a wrong current code', b => { b.answerDialogs.push(true); b.answers.push([/CURRENT E2E recovery code/, newCode()]); }, /not this account.s current recovery code\. Nothing was changed/],
    ['Cancel at the new code', b => { b.answerDialogs.push(true); b.answers.push([/Copy this NEW E2E recovery code/, null]); }, /Nothing was changed.*discard the new code/],
    ['a new code typed back wrong', b => { b.answerDialogs.push(true); b.answers.push([/Paste your saved NEW/, 'something else']); }, /Nothing was changed.*discard the new code/],
  ]) {
    const a = await account();
    const b = await browser(a.server, { code: a.code }).signIn();
    const before = a.server.snapshot();
    arrange(b);
    await b.command('new-recovery-code');
    assert.equal(a.server.snapshot(), before, what + ': nothing on the server changed');
    assert.ok(!a.server.frames.some(m => String(m.type).startsWith('e2e_rekey_')), what + ': the server was not even asked');
    assert.ok(b.said(told), what + ': ' + b.notices.slice(-2).join(' | '));
    assert.ok(b.ready() && b.E2E._krDigest === sha256hex(a.keyring), what + ': the page works on as before');
  }
  // The page is closed, or the connection is lost, at every step up to the commit.
  for (const stopAt of ['e2e_rekey_begin', 'e2e_rekey_get', 'e2e_rekey_put', 'e2e_rekey_commit']) {
    const a = await account();
    const b = await browser(a.server, { code: a.code }).signIn();
    const before = a.server.snapshot();
    a.server.faults.before = async m => { if (m.type === stopAt) { a.server.faults.stopped = true; b.close(); } };
    b.answerDialogs.push(true);
    const running = b.command('new-recovery-code');
    assert.ok(await until(() => a.server.faults.stopped), 'reached ' + stopAt);
    assert.equal(a.server.snapshot(), before, `stopped at ${stopAt}: the account is unchanged`);
    // The server comes back (its staging area is dropped at the start, see the Rust tests).
    a.server.faults = {}; a.server.rekey = null;
    void running.catch(() => {});
    // The same browser after a reload, and a new one, open with the OLD code as before.
    for (const disk of [b.disk, undefined]) {
      const again = await browser(a.server, { code: a.code, ...(disk ? { disk } : {}) }).signIn();
      assert.ok(again.ready(), `after a stop at ${stopAt}: ` + again.errors.join('\n') + again.notices.join('\n'));
      assert.deepEqual(await identityOf(again), a.me.pub);
      assert.equal(again.E2E.dmSessions.bob?.RK, a.session.RK);
      assert.deepEqual(again.dialogs, []);
    }
  }
  // A connection that drops while the page stays open: the page says so and works on.
  const a = await account();
  const b = await browser(a.server, { code: a.code }).signIn();
  const before = a.server.snapshot();
  a.server.faults.silent = m => m.type === 'e2e_rekey_put';
  b.context._e2eReq = (orig => (msg, type, timeout, ...rest) => orig(msg, type, String(msg.type).startsWith('e2e_rekey_') ? 60 : timeout, ...rest))(b.context._e2eReq);
  await changeKeys(b);
  assert.equal(a.server.snapshot(), before);
  assert.ok(b.said(/Nothing was changed\. Your current recovery code stays valid; discard the new code/), b.notices.slice(-3).join(' | '));
  assert.ok(b.ready());
  assert.ok(a.server.frames.some(m => m.type === 'e2e_rekey_abort'), 'and the staging area is given back');
});

test('FBL-3-4: the commit is all or nothing; a lost answer is settled by what the server holds', async () => {
  // The change happened but its answer never arrived: the page reads the keyring and goes on.
  const a = await account();
  const b = await browser(a.server, { code: a.code }).signIn();
  a.server.faults.loseCommitAnswer = true;
  b.context._e2eReq = (orig => (msg, type, timeout, ...rest) => orig(msg, type, msg.type === 'e2e_rekey_commit' ? 80 : timeout, ...rest))(b.context._e2eReq);
  const code = await changeKeys(b);
  assert.equal(a.server.commits, 1);
  assert.notEqual(a.server.keyring.blob, a.keyring);
  assert.ok(b.ready() && b.E2E._krDigest === sha256hex(a.server.keyring.blob), b.notices.slice(-4).join(' | '));
  assert.ok(b.said(/Done\. Your NEW recovery code is active/));
  assert.ok((await browser(a.server, { code }).signIn()).ready());
  // The page cannot reach the server at all after the commit: it says to keep both codes,
  // and at the next unlock the new code opens the account on this browser.
  const c = await account();
  const d = await browser(c.server, { code: c.code }).signIn();
  c.server.faults.loseCommitAnswer = true;
  c.server.faults.before = async m => { if (m.type === 'e2e_load_keyring' && c.server.commits) c.server.faults.silent = () => true; };
  d.context._e2eReq = (orig => (msg, type, timeout, match, retries, ...rest) => orig(msg, type, c.server.commits || msg.type === 'e2e_rekey_commit' ? 80 : timeout, match, c.server.commits ? 0 : retries, ...rest))(d.context._e2eReq);
  const code2 = await changeKeys(d);
  assert.equal(c.server.commits, 1);
  assert.ok(d.said(/KEEP BOTH CODES/), d.notices.slice(-3).join(' | '));
  c.server.faults = {};
  const later = browser(c.server, { code: code2, disk: d.disk });
  await later.signIn();
  assert.ok(later.ready(), later.errors.join('\n') + later.notices.join('\n'));
  assert.ok(later.prompts.some(p => /Enter the NEW recovery code/.test(p)), 'it asked for the new code');
  assert.equal(pinOf(later).digest, sha256hex(c.server.keyring.blob));
  // The commit request is still on its way (an old connection) when the page gives up
  // waiting: the page calls the change off before it asks what the server holds, so the
  // late request changes nothing, and "nothing was changed" is true.
  const g = await account();
  const h = await browser(g.server, { code: g.code }).signIn();
  const before = g.server.snapshot();
  let late = null;
  const honest = g.server.handle;
  g.server.handle = (m, reply) => m.type === 'e2e_rekey_commit' ? void (late = () => honest(m, reply)) : honest(m, reply);
  h.context._e2eReq = (orig => (msg, type, timeout, ...rest) => orig(msg, type, msg.type === 'e2e_rekey_commit' ? 80 : timeout, ...rest))(h.context._e2eReq);
  await changeKeys(h);
  assert.ok(late, 'the commit was on its way');
  assert.ok(h.said(/The server did not answer\. Nothing was changed/), h.notices.slice(-3).join(' | '));
  await late();
  await sleep(30);
  assert.equal(g.server.snapshot(), before, 'the late request changed nothing');
  assert.ok(h.ready() && (await browser(g.server, { code: g.code }).signIn()).ready(), 'and the old code is still the valid one');

  // The server decided the change but could not finish it (a storage fault): the page never
  // says "nothing was changed" or "discard the new code"; once the server has finished, the
  // new code opens the account.
  const e = await account();
  const f = await browser(e.server, { code: e.code }).signIn();
  e.server.faults.unfinished = true;
  const code3 = await changeKeys(f);
  assert.ok(f.said(/could not finish yet.*KEEP BOTH CODES/), f.notices.slice(-3).join(' | '));
  assert.ok(!f.notices.slice(-4).some(n => /Nothing was changed|discard the new code/.test(n)), f.notices.slice(-4).join(' | '));
  e.server.faults = {}; e.server.finish();
  const after = browser(e.server, { code: code3, disk: f.disk });
  await after.signIn();
  assert.ok(after.ready(), after.errors.join('\n') + after.notices.join('\n'));
  assert.deepEqual(await identityOf(after), e.me.pub);
});

test('FBL-3-4: what another device writes during the change is sealed again, never overwritten and never left under the old key', async () => {
  const a = await account();
  const b = await browser(a.server, { code: a.code }).signIn();
  const newer = makeSession(13), carol = makeSession(1);
  let wrote = false;
  // Just before the first commit arrives another device (still on the old key, as it must
  // be) moves bob's ratchet on, starts a chat with carol and uses up a prekey half.
  a.server.faults.before = async m => {
    if (m.type !== 'e2e_rekey_commit' || wrote) return;
    wrote = true;
    a.server.sessions.set('bob', await sealV3(a.master, sess('bob'), newer));
    a.server.sessions.set('carol', await sealV3(a.master, sess('carol'), carol));
    a.server.sessions.delete('__spk__4');
  };
  a.server.faults.perAnswer = 2;   // answers come in small parts, as with a large account
  const code = await changeKeys(b);
  assert.ok(wrote && a.server.commits === 1, b.notices.slice(-4).join(' | '));
  assert.equal(a.server.frames.filter(m => m.type === 'e2e_rekey_commit').length, 2, 'the first commit was refused, the second went through');
  const master = await masterOf(a.server.keyring.blob, code);
  assert.equal(JSON.parse(await openV3(master, sess('bob'), a.server.sessions.get('bob'))).RK, newer.RK, 'the newer ratchet, under the new key');
  assert.equal(JSON.parse(await openV3(master, sess('carol'), a.server.sessions.get('carol'))).RK, carol.RK, 'the chat started meanwhile came along');
  assert.equal(a.server.sessions.has('__spk__4'), false, 'a record deleted meanwhile did not come back');
  for (const [ctx, blob] of everyRecord(a.server)) assert.equal(await opens(a.master, ctx, blob), false, 'nothing is left under the old key: ' + ctx.replace('\n', ' '));
  assert.ok(b.ready());
});

test('FBL-3-4: a large account goes through in batches, every record exactly once', async () => {
  const a = await account();
  const sessions = new Map();
  for (let i = 0; i < 330; i++) {
    const name = i % 3 ? 'peer' + i : '__otpk__' + i, value = makeSession(i);
    sessions.set(name, value);
    a.server.sessions.set(name, await sealV3(a.master, sess(name), value));
  }
  const b = await browser(a.server, { code: a.code }).signIn();
  const code = await changeKeys(b);
  assert.equal(a.server.commits, 1, b.notices.slice(-4).join(' | '));
  const master = await masterOf(a.server.keyring.blob, code);
  for (const [name, value] of sessions)
    assert.equal(JSON.parse(await openV3(master, sess(name), a.server.sessions.get(name))).RK, value.RK, name);
  for (const [ctx, blob] of everyRecord(a.server)) assert.equal(await opens(a.master, ctx, blob), false);
  const puts = a.server.frames.filter(m => m.type === 'e2e_rekey_put');
  assert.ok(puts.length > 5 && puts.every(m => m.items.length <= 32 && JSON.stringify(m).length < 64 * 1024), 'batches a server frame can carry');
  const total = 330 + 4 + 1 + 1 + 1;   // + settings, bob, two prekey halves; identity; floor; one channel key
  assert.ok(b.said(new RegExp(`${total} stored records were locked again with the new key`)), b.notices.slice(-4).join(' | '));
  assert.ok(b.ready());
});

test('FBL-3-4: a stored record that does not open is never dropped silently: the user decides, and Cancel changes nothing', async () => {
  for (const accept of [false, true]) {
    const a = await account();
    const stray = await sealV3(rand(32), sess('erin'), makeSession(2));   // sealed with some other key
    a.server.sessions.set('erin', stray);
    const b = await browser(a.server, { code: a.code }).signIn();
    const before = a.server.snapshot();
    b.answerDialogs.push(true, accept);
    await b.command('new-recovery-code');
    assert.match(b.dialogs[1], /1 stored record could not be opened with your current encryption key/);
    if (!accept) {
      assert.equal(a.server.snapshot(), before, 'Cancel: nothing changed');
      assert.ok(b.said(/Nothing was changed/) && b.ready());
    } else {
      assert.equal(a.server.commits, 1);
      assert.equal(a.server.sessions.get('erin'), stray, 'left exactly as it was');
      assert.ok(b.said(/1 that could not be opened was left as it was/), b.notices.slice(-4).join(' | '));
      assert.ok(b.ready());
    }
  }
});

test('FBL-3-4: the other devices of the account ask for the NEW code and then work again; the old code and an older keyring are refused', async () => {
  const a = await account();
  const b = await browser(a.server, { code: a.code }).signIn();          // the device that changes the code
  const open = await browser(a.server, { code: a.code }).signIn();       // another device, unlocked while it happens
  const closed = await browser(a.server, { code: a.code }).signIn();     // a third one, page closed meanwhile
  closed.close();
  const tab = await browser(a.server, { code: a.code, disk: b.disk }).signIn();   // a second tab of the changing browser
  // The open device has settings of its own that the server does not have yet.
  open.E2E.state.trust.erin = { fp: 'v2:ERIN', t: 5, n: 1 };
  open.context.__st = open.E2E.state;
  const dev = JSON.parse(open.disk.ls.get('cryptirc_e2e_dev_' + USER));
  dev.st = await sealV3(a.master, sess('__state__'), { ...plain(open.E2E.state), seq: dev.seq + 1 }); dev.seq += 1;
  open.disk.ls.set('cryptirc_e2e_dev_' + USER, JSON.stringify(dev));
  open.run('_e2eDevCache = null');
  const code = await changeKeys(b);
  assert.equal(a.server.commits, 1, b.notices.slice(-4).join(' | '));

  // Another tab of the browser that made the change (same storage, so the new keyring is
  // already pinned there): it locks with the same words and opens with the new code.
  assert.ok(await until(() => tab.E2E._lockReason === 'rekeyed'), 'the other tab locked: ' + tab.notices.slice(-3).join(' | '));
  assert.ok(tab.said(/recovery code of this account was changed/) && !tab.said(/continuity/i), tab.notices.slice(-3).join(' | '));
  tab.code = code;
  await tab.unlock();
  assert.ok(tab.ready(), tab.errors.join('\n') + tab.notices.slice(-4).join('\n'));
  assert.equal(tab.E2E.trustStore.bob.verified, true);

  // The open device: told at once, locked, nothing of its old key left in use.
  assert.ok(await until(() => open.E2E._lockReason === 'rekeyed'), 'the open device locked: ' + open.notices.slice(-3).join(' | '));
  assert.equal(open.E2E.keyReady, false);
  assert.ok(open.said(/The recovery code of this account was changed on another device or in another tab\. Encrypted chats are locked on this browser until you enter the NEW recovery code: run \/encrypt unlock/));
  assert.equal(pinOf(open).digest, sha256hex(a.keyring), 'its pin is still the old keyring');
  // It types the OLD code: refused, still locked, pin unchanged.
  open.code = a.code;
  await open.unlock();
  assert.equal(open.E2E.keyReady, false);
  assert.ok(open.prompts.some(p => /was changed on another device or in another tab\. Enter the NEW recovery code/.test(p)));
  assert.ok(open.said(/That recovery code did not unlock your encrypted chats\. This account.s recovery code was changed: enter the new one/));
  assert.equal(pinOf(open).digest, sha256hex(a.keyring));
  // With the NEW code it works again, pins the new keyring, and kept its own settings.
  open.code = code;
  await open.unlock();
  assert.ok(open.ready(), open.errors.join('\n') + open.notices.slice(-4).join('\n'));
  assert.equal(pinOf(open).digest, sha256hex(a.server.keyring.blob));
  assert.equal(pinOf(open).gen, 1);
  assert.deepEqual(await identityOf(open), a.me.pub);
  assert.equal(open.E2E.dmSessions.bob?.RK, a.session.RK);
  assert.equal(open.E2E.trustStore.bob.verified, true);
  assert.equal(open.E2E.state.trust.erin?.fp, 'v2:ERIN', 'what only this browser had saved is not lost');
  assert.ok(open.said(/The new recovery code is active on this browser/));
  await settle(open);
  assert.deepEqual(a.server.refused, [], 'and its writes are taken again');

  // The device whose page was closed: at its next load it says what happened and waits.
  const reopened = browser(a.server, { code: a.code, disk: closed.disk });
  await reopened.vaultUnlock();
  assert.equal(reopened.E2E.keyReady, false);
  assert.equal(reopened.E2E._lockReason, 'rekeyed');
  assert.ok(reopened.said(/was changed on another device/));
  reopened.code = code;
  await reopened.unlock();
  assert.ok(reopened.ready(), reopened.errors.join('\n') + reopened.notices.slice(-4).join('\n'));
  assert.equal(reopened.E2E.trustStore.bob.verified, true);
  assert.equal(pinOf(reopened).digest, sha256hex(a.server.keyring.blob));

  // A server that hands the OLD keyring and the OLD records back to a browser that follows
  // the new one: refused as before, whatever code the user has.
  const rolled = makeServer({ keyring: { blob: a.keyring, migrated: true }, identity: await sealV3(a.master, 'identity', a.me.json),
    sessions: new Map([['__state__', await sealV3(a.master, sess('__state__'), a.state)]]) });
  const victim = browser(rolled, { code: a.code, disk: reopened.disk });
  await victim.signIn();
  assert.equal(victim.E2E.keyReady, false);
  assert.ok(victim.said(/does not match this browser.s trusted keyring/), victim.notices.join(' | '));
  assert.ok(!victim.prompts.some(p => /recovery code/i.test(p)), 'it does not even ask for a code');
  assert.equal(pinOf(victim).digest, sha256hex(a.server.keyring.blob));
});

test('FBL-3-4: the server cannot make a browser follow a keyring of its own, or raise the count on an old one', async () => {
  const a = await account();
  const b = await browser(a.server, { code: a.code }).signIn();
  b.close();
  // (1) The real old keyring with its count raised in the salt: the code no longer opens it.
  const forged = JSON.parse(atob(a.keyring.slice(5)));
  const salt = unb64(forged.s); salt.set([0x6b, 0x67, 0x65, 0x6e, 0, 0, 5], 9); forged.s = b64(salt);
  const raised = 'e2k3.' + btoa(JSON.stringify(forged));
  assert.equal((await tools._e2eKeyringPin(raised)).gen, 5);
  a.server.keyring = { blob: raised, migrated: true };
  const one = browser(a.server, { code: a.code, disk: b.disk });
  await one.signIn();
  assert.equal(one.E2E.keyReady, false, 'the raised keyring opens nothing');
  assert.equal(pinOf(one).digest, sha256hex(a.keyring), 'and is not pinned');
  // (2) A keyring the server made itself, with a key and a code of its own and a high count:
  // the user's code does not open it either.
  const own = await tools._e2eWrapKeyring(rand(32), null, newCode(), USER, true, 9);
  a.server.keyring = { blob: own, migrated: true };
  const two = browser(a.server, { code: a.code, disk: b.disk });
  await two.signIn();
  assert.equal(two.E2E.keyReady, false);
  assert.equal(pinOf(two).digest, sha256hex(a.keyring));
  // (3) A keyring that is merely different (no higher count): the continuity refusal as before.
  a.server.keyring = { blob: await tools._e2eWrapKeyring(a.master.slice(), null, a.code, USER, true), migrated: true };
  const three = browser(a.server, { code: a.code, disk: b.disk });
  await three.signIn();
  assert.equal(three.E2E.keyReady, false);
  assert.ok(three.said(/does not match this browser.s trusted keyring/));
  assert.ok(!three.prompts.some(p => /recovery code/i.test(p)));
});

test('FBL-3-4: a server that lies during the change gets nothing sealed as the account\'s that the page did not check', async () => {
  // (1) Another identity (an older one of the account, say) in place of the current one.
  const a = await account();
  const b = await browser(a.server, { code: a.code }).signIn();
  const before = a.server.snapshot();
  const other = await makeIdentity();
  const swapped = await sealV3(a.master, 'identity', other.json);
  const honest = a.server.handle;
  a.server.handle = (m, reply) => honest(m, ev => reply(ev.type === 'e2e_rekey_blobs'
    ? { ...ev, blobs: ev.blobs.map(([id, blob]) => [id, id === 'identity' ? swapped : blob]) } : ev));
  await changeKeys(b);
  assert.equal(a.server.snapshot(), before, 'nothing was changed');
  assert.ok(b.said(/Your encryption identity was changed on another device\. Nothing was changed/), b.notices.slice(-3).join(' | '));
  assert.ok(b.ready());
  // (2) Settings of the server's choosing: what gets sealed is the page's own checked copy
  // with the server's merged in by the rules of every save, never the server's bytes. Here
  // the server hands back an OLDER genuine copy in which bob was not verified yet.
  const c = await account();
  const d = await browser(c.server, { code: c.code }).signIn();
  const older = await sealV3(c.master, sess('__state__'), { ...c.state, seq: 3, trust: { bob: { fp: c.bob.fp, ver: false, t: 1, n: 1 } } });
  const honest2 = c.server.handle;
  c.server.handle = (m, reply) => honest2(m, ev => reply(ev.type === 'e2e_rekey_blobs'
    ? { ...ev, blobs: ev.blobs.map(([id, blob]) => [id, id === 's:__state__' ? older : blob]) } : ev));
  const code = await changeKeys(d);
  // The commit is refused for that record (its staged copy was made from other bytes than
  // the server holds), so the change does not go through on a lie about the settings.
  assert.equal(c.server.commits || 0, 0, d.notices.slice(-3).join(' | '));
  assert.ok(d.said(/Nothing was changed/));
  assert.ok(code && d.ready());
  assert.equal(d.E2E.trustStore.bob.verified, true, 'and the page keeps what it had checked');
});

test('FBL-3-4: a page that still holds the old key cannot write over the new data', async () => {
  const a = await account();
  const b = await browser(a.server, { code: a.code }).signIn();
  const stale = await browser(a.server, { code: a.code }).signIn();
  a.server.clients.clear();                 // this page hears nothing about the change …
  a.server.clients.add(ev => { if (!b.closed && ev.type !== 'error') b.context.e2eHandleEvent(ev); });
  await changeKeys(b);
  assert.equal(a.server.commits, 1);
  const after = a.server.snapshot();
  // … and goes on writing with the old key: a prekey half, a channel key, a new identity,
  // a ratchet step, its settings.
  stale.context.__blob = await sealV3(a.master, sess('__spk__'), { spk_id: 9 });
  await stale.run(`_e2eWs({ type: 'e2e_store_session', partner: '__spk__', blob: __blob })`);
  await stale.run(`_e2eWs({ type: 'e2e_store_channel_key', channel: '#secret', blob: __blob })`);
  await stale.run(`_e2eWs({ type: 'e2e_store_identity', blob: __blob })`);
  const commit = plain(await stale.run(`_e2eReq({ type: 'e2e_commit_session', partner: 'bob', blob: __blob, expect: '', req: 'r1', dv: 'd' }, 'e2e_session_committed', 500, ev => ev.req === 'r1', 0)`));
  assert.equal(commit?.ok, false);
  assert.equal(commit?.identity_changed, true, 'a refused ratchet step is answered like an identity change: the page checks its keys');
  stale.E2E.state.dm.erin = { on: 1, n: 1 };
  await stale.run('e2eSaveState()');
  await sleep(50);
  assert.equal(a.server.snapshot(), after, 'nothing it sent was stored');
  assert.ok(a.server.refused.length >= 4, String(a.server.refused.length));
  assert.ok(stale.said(/E2E: this account's recovery code was changed on another device\. Reload CryptIRC on this device, then enter the new recovery code/));
  // When it checks its keys (after such an answer, or at its next reconnect) it ends locked,
  // asking for the new code.
  stale.run('e2eOnSocketAuthed(); E2E._resyncKickAt = 0; _e2eKickResync()');
  assert.ok(await until(() => stale.E2E._lockReason === 'rekeyed'), stale.notices.slice(-3).join(' | '));
  assert.equal(stale.E2E.keyReady, false);
});

test('FBL-3-4: remembered browsers are forgotten by the change; the one that made it, and others after the new code, remember the new key', async () => {
  const a = await account();
  const b = await browser(a.server, { code: a.code }).signIn();
  const other = await browser(a.server, { code: a.code }).signIn();
  for (const x of [b, other]) {
    assert.equal(await x.run('e2eSetRememberDevice(true)'), true, x.notices.slice(-3).join(' | ') + x.errors.join('\n'));
    assert.equal(x.disk.idb.get(JSON.stringify('m:' + USER))?.v, 4);
  }
  // A third browser remembers too and stays open; it has a remembered private message.
  const open = await browser(a.server, { code: a.code }).signIn();
  assert.equal(await open.run('e2eSetRememberDevice(true)'), true);
  const wire = '[e2edm2]' + btoa(JSON.stringify({ h: { d: 'x', n: 1, p: 0 }, c: 'AAAA' }));
  await open.run(`e2eRememberDmHistory(${JSON.stringify(NET)}, 'bob', 'bob', ${JSON.stringify(wire)}, 'kept on the open browser', false, { id: 7, ts: 1700000000 })`);
  const opened = await browser(a.server, { disk: open.disk }).vaultUnlock().then(() => null);   // (a reload: it opens from its saved key)
  const tab = browser(a.server, { code: a.code, disk: open.disk });
  await tab.vaultUnlock(); await settle(tab);
  assert.ok(tab.ready() && tab.E2E._openedFromRemembered, 'opened from the remembered key: ' + tab.notices.join(' | '));
  assert.equal(a.server.devices.size, 3);
  const oldIds = [...a.server.devices.keys()];
  other.close(); open.close();
  const code = await changeKeys(b);
  assert.equal(a.server.commits, 1, b.notices.slice(-4).join(' | '));
  assert.ok(oldIds.every(id => a.server.revoked.has(id)), 'the server gives out no secret for a saved copy of the old key any more');
  // The browser that made the change remembers the NEW key: a reload opens without a code.
  assert.ok(b.said(/This browser remembers encrypted chats again, with the new key/), b.notices.slice(-6).join(' | '));
  const again = browser(a.server, { disk: b.disk });
  await again.vaultUnlock(); await settle(again);
  assert.ok(again.ready(), 'opened from the remembered new key: ' + again.errors.join('\n') + again.notices.join('\n'));
  assert.deepEqual(again.prompts, []);
  // The other remembered browser: its saved copy is dead; it asks for the new code, works
  // again and remembers the new key.
  const back = browser(a.server, { code, disk: other.disk });
  await back.vaultUnlock(); await settle(back);
  assert.equal(back.E2E.keyReady, false, 'the saved copy of the old key opens nothing');
  await back.unlock();
  assert.ok(back.prompts.some(p => /Enter the NEW recovery code/.test(p)));
  assert.ok(back.ready(), back.errors.join('\n') + back.notices.slice(-5).join('\n'));
  assert.ok(await until(() => back.said(/remembers encrypted chats again, with the new key/)), back.notices.slice(-5).join(' | '));
  const third = browser(a.server, { disk: other.disk });
  await third.vaultUnlock(); await settle(third);
  assert.ok(third.ready(), third.errors.join('\n') + third.notices.join('\n'));
  // The remembered browser whose page was open: the "forgotten" event did not cost it its
  // old key before the lock, so after the new code its saved message still opens.
  assert.ok(await until(() => tab.E2E._lockReason === 'rekeyed'), tab.notices.slice(-3).join(' | '));
  assert.ok(tab.said(/recovery code of this account was changed/));
  tab.code = code;
  await tab.unlock();
  assert.ok(tab.ready(), tab.errors.join('\n') + tab.notices.slice(-4).join('\n'));
  const texts = [...(await tab.run(`e2eReadDmHistory(${JSON.stringify(NET)}, 'bob', [{ id: 7, ts: 1700000000, from: 'bob', text: ${JSON.stringify(wire)} }])`)).values()];
  assert.deepEqual(texts, ['kept on the open browser']);
});

test('FBL-3-4: what the browser itself keeps under the master key moves to the new key', async () => {
  const a = await account();
  const b = await browser(a.server, { code: a.code }).signIn();
  // A remembered private message, this device's copy of a session, and a sealed local store.
  const wire = '[e2edm2]' + btoa(JSON.stringify({ h: { d: 'x', n: 1, p: 0 }, c: 'AAAA' }));
  await b.run(`e2eRememberDmHistory(${JSON.stringify(NET)}, 'bob', 'bob', ${JSON.stringify(wire)}, 'remembered text', false, { id: 7, ts: 1700000000 })`);
  const remembered = async x => [...(await x.run(`e2eReadDmHistory(${JSON.stringify(NET)}, 'bob', [{ id: 7, ts: 1700000000, from: 'bob', text: ${JSON.stringify(wire)} }])`)).values()];
  assert.deepEqual(await remembered(b), ['remembered text']);
  b.disk.idb.set(JSON.stringify('s:' + USER + ':bob'), { ep: 12, blob: await sealV3(a.master, 'devsession\nbob', { ...a.session, skipped: { k: 'v' } }) });
  b.disk.idb.set(JSON.stringify('si:' + USER), { n: ['bob'] });
  b.disk.ls.set('cryptirc_sealed_hist', b64(await gcm(a.master, te.encode('["typed line"]'), te.encode('CryptIRC-local-seal-v1\nhist\n' + USER))));
  // A second tab of this browser that hears nothing of the change (it stays on the old key).
  const quiet = await browser(a.server, { code: a.code, disk: b.disk }).signIn();
  a.server.clients.forEach(deliver => { if (deliver !== [...a.server.clients][0]) a.server.clients.delete(deliver); });
  const reactions = JSON.stringify(['chat-reactions-v1', USER, 'sealed']);
  b.disk.idb.set(reactions, new Uint8Array(await gcm(a.master, te.encode('[["k",{"entries":[]}]]'), blobAad('chat-reactions-v1\n' + USER))));
  const snapshot = d => ({ ls: new Map(d.ls), idb: new Map(d.idb) });
  const diskBefore = snapshot(b.disk);
  const code = await changeKeys(b);
  assert.equal(a.server.commits, 1, b.notices.slice(-4).join(' | '));
  const master = await masterOf(a.server.keyring.blob, code);
  assert.deepEqual(await remembered(b), ['remembered text'], 'the remembered message still opens on this page');
  // The tab on the old key looks at the chat's history: it cannot read the moved texts, and
  // it must not take them for a foreign index and delete them.
  assert.ok(quiet.E2E.keyReady, 'the quiet tab is still on the old key');
  assert.deepEqual(await remembered(quiet), []);
  assert.deepEqual(await remembered(b), ['remembered text'], 'still there after the other tab looked');
  const copy = b.disk.idb.get(JSON.stringify('s:' + USER + ':bob'));
  assert.equal(JSON.parse(await openV3(master, 'devsession\nbob', copy.blob)).skipped.k, 'v', 'the device copy of the session is under the new key');
  assert.equal(td.decode(await ungcm(master, unb64(b.disk.ls.get('cryptirc_sealed_hist')), te.encode('CryptIRC-local-seal-v1\nhist\n' + USER))), '["typed line"]');
  assert.equal(td.decode(await ungcm(master, b.disk.idb.get(reactions), blobAad('chat-reactions-v1\n' + USER))), '[["k",{"entries":[]}]]', 'the reactions of encrypted chats too');
  // The page is closed right after the commit, at each point of what follows it. Wherever it
  // stopped, the browser opens with the new code (never "could not be authenticated").
  const devKey = 'cryptirc_e2e_dev_' + USER, pinKey = JSON.stringify('pin:' + USER);
  for (const [stoppedAfter, make] of [
    ['the commit', () => snapshot(diskBefore)],
    ['its copy of the settings', () => { const d = snapshot(diskBefore); d.ls.set(devKey, b.disk.ls.get(devKey)); return d; }],
    ['the pin', () => { const d = snapshot(diskBefore); d.ls.set(devKey, b.disk.ls.get(devKey)); d.idb.set(pinKey, b.disk.idb.get(pinKey)); return d; }],
  ]) {
    const stopped = browser(a.server, { code, disk: make() });
    await stopped.signIn();
    assert.ok(stopped.ready(), `closed after ${stoppedAfter}: ` + stopped.errors.join('\n') + stopped.notices.slice(-3).join(' | '));
    assert.equal(stopped.E2E.trustStore.bob.verified, true);
    assert.equal(stopped.disk.idb.has(reactions), false, `closed after ${stoppedAfter}: a store that can never be opened is removed`);
  }
  // A browser of the account that was closed meanwhile has no old key any more: what it
  // cannot open is removed, so that later updates of those stores do not fail for ever.
  const away = browser(a.server, { code });
  away.disk.idb.set('"pin:' + USER + '"', await tools._e2eKeyringPin(a.keyring));
  away.disk.idb.set(reactions, new Uint8Array(await gcm(a.master, te.encode('[]'), blobAad('chat-reactions-v1\n' + USER))));
  away.disk.idb.set(JSON.stringify('s:' + USER + ':bob'), { ep: 12, blob: await sealV3(a.master, 'devsession\nbob', a.session) });
  away.disk.idb.set(JSON.stringify('si:' + USER), { n: ['bob'] });
  await away.signIn();
  assert.ok(away.ready(), away.errors.join('\n') + away.notices.slice(-4).join('\n'));
  assert.equal(away.disk.idb.has(reactions), false);
  assert.equal(away.disk.idb.has(JSON.stringify('s:' + USER + ':bob')) && !!(await opens(a.master, 'devsession\nbob', away.disk.idb.get(JSON.stringify('s:' + USER + ':bob'))?.blob || 'e2e3.')), false);
  assert.ok(away.said(/can no longer be opened here/));
  // After a reload with the new code as well.
  const again = await browser(a.server, { code, disk: b.disk }).signIn();
  assert.ok(again.ready(), again.errors.join('\n'));
  assert.deepEqual(await remembered(again), ['remembered text']);
});

test('FBL-3-4: an account that has not finished an upgrade, or a locked page, cannot start a change', async () => {
  const a = await account();
  const b = browser(a.server, { code: a.code });
  await b.vaultUnlock();
  b.answerDialogs.push(true);
  await b.command('new-recovery-code');
  assert.ok(b.said(/Unlock encrypted chats on this device first/));
  assert.deepEqual(b.dialogs, []);
  await b.unlock();
  b.E2E._fullyUpgraded = false;
  await b.command('new-recovery-code');
  assert.ok(b.said(/encryption upgrade of this account is not finished yet/));
  assert.ok(!a.server.frames.some(m => String(m.type).startsWith('e2e_rekey_')));
});

// ═══ After the merge with groups D, E and F ══════════════════════════════════════════════
// The account's published prekeys as CryptIRC 0.5.49 left them: one signed prekey, never
// rotated, its private half in the `__spk__` record and under its id. (A page that can
// adds the post-quantum prekey itself at its first unlock, as it does for such accounts.)
// From here on the stand-in server also answers prekey upkeep.
async function publishPrekeys(a, id = 1) {
  const pair = await subtle.generateKey({ name: 'ECDH', namedCurve: 'P-256' }, true, ['deriveKey', 'deriveBits']);
  const pub = await tools.exportPub(pair.publicKey, 'ECDH');
  const record = { spk_priv: await subtle.exportKey('jwk', pair.privateKey), spk_pub: pub, spk_id: id };
  const signature = b64(new Uint8Array(await subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, a.me.keys.signKeyPair.privateKey, unb64(pub))));
  for (const name of [...a.server.sessions.keys()]) if (name.startsWith('__spk__')) a.server.sessions.delete(name);
  a.server.sessions.set('__spk__', await sealV3(a.master, sess('__spk__'), record));
  a.server.sessions.set('__spk__' + id, await sealV3(a.master, sess('__spk__' + id), record));
  a.server.bundle = { identity_dh_key: a.me.pub[0], identity_sign_key: a.me.pub[1], signed_prekey: { key_id: id, public_key: pub, signature } };
  a.server.upkeep = true;
}
const prekeySlots = server => [...server.sessions.keys()].filter(name => /^__(pq)?spk__\d*$/.test(name)).sort();
// A contact, as far as starting a chat goes: X3DH / PQXDH against a fetched bundle (no
// one-time prekey). Returns the offer's header and the secret both sides must arrive at.
async function contact() {
  const id = await makeIdentity(), context = scratch(ENGINE, true);
  context.__keys = id.keys;
  vm.runInContext('E2E.identityKeys = __keys;', context);
  return { id, offer: async bundle => {
    context.__bundle = plain(bundle);
    const x = await vm.runInContext('x3dhInitiate(__bundle)', context);
    return { secret: b64(x.sharedSecret), pq: !!x.pq, header: plain({ sender_ik: id.pub[0], sender_sign_ik: id.pub[1], ephemeral_pub: x.ephemeralPub,
      used_otpk_id: x.usedOTPKId, spk_id: bundle.signed_prekey.key_id, ...(x.pq ? { pq_key_id: x.pq.key_id, pq_ct: x.pq.ct } : {}) }) };
  } };
}
// The page answers an offer: it needs the private halves of the prekeys the offer names.
async function answerOffer(page, offer) {
  page.context.__offer = plain(offer.header);
  try { return b64((await page.run('x3dhRespond(__offer)')).sharedSecret); } catch (e) { return 'NOT OPENED: ' + (e?.message || e); }
}
const framesOf = (page, type, from = 0) => page.frames.slice(from).filter(m => m.type === type);

test('FBL-3-4 with rotated prekeys (FBL-1-4): an offer made against the previous pair still opens after a key change, and upkeep goes on with the new key', async () => {
  const a = await account();
  await publishPrekeys(a);
  const b = await browser(a.server, { code: a.code, kem: true }).signIn();
  assert.ok(await until(() => !!a.server.bundle.pq_prekey), 'the page added its post-quantum prekey: ' + b.errors.join('\n'));
  const carol = await contact();
  const early = await carol.offer(a.server.bundle);   // against the pair that is replaced next
  assert.ok(early.pq, 'the offer uses the post-quantum prekey too');
  assert.equal(await b.run('_e2ePrekeyPass()'), 'rotated', 'a pair that was never rotated is replaced at the first pass');
  const published = plain(a.server.bundle);
  assert.notEqual(published.signed_prekey.key_id, 1);
  const late = await carol.offer(a.server.bundle);    // against the published pair
  const slots = prekeySlots(a.server);
  assert.ok(slots.includes('__spk__1') && slots.includes('__pqspk__' + early.header.pq_key_id), 'the previous pair\'s private halves are kept: ' + slots);

  const code = await changeKeys(b);
  assert.equal(a.server.commits, 1, b.notices.slice(-4).join(' | '));
  assert.ok(b.ready(), b.errors.join('\n') + b.notices.slice(-3).join(' | '));
  const master = await masterOf(a.server.keyring.blob, code);
  // Every stored private half is stored still, and opens with the new key only.
  assert.deepEqual(prekeySlots(a.server), slots);
  for (const name of slots) {
    assert.ok(await opens(master, sess(name), a.server.sessions.get(name)), `${name} opens with the new key`);
    assert.ok(!await opens(a.master, sess(name), a.server.sessions.get(name)), `${name} no longer opens with the old key`);
  }
  assert.deepEqual(plain(a.server.bundle), published, 'the published pair is the same');
  // Both offers open: on the page that made the change, and on a browser that has only the new code.
  assert.equal(await answerOffer(b, early), early.secret, 'an offer against the previous pair, on the page that changed the key');
  assert.equal(await answerOffer(b, late), late.secret);
  const fresh = await browser(a.server, { code, kem: true }).signIn();
  assert.ok(fresh.ready(), fresh.errors.join('\n'));
  assert.equal(await answerOffer(fresh, early), early.secret, 'an offer against the previous pair, on another browser after the new code');
  assert.equal(await answerOffer(fresh, late), late.secret);

  // Upkeep reads the re-sealed record: nothing is due, and the previous pair is still listed with its deadline.
  const record = a.server.sessions.get('__spk__'), updates = a.server.prekeyUpdates;
  assert.equal(await b.run('_e2ePrekeyPass()'), 'ok');
  assert.equal(a.server.sessions.get('__spk__'), record, 'the record was not replaced');
  assert.equal(a.server.prekeyUpdates, updates);
  const kept = JSON.parse(await openV3(master, sess('__spk__'), record)).pk.prev;
  assert.ok(kept.some(e => e.s === 1 && e.q === early.header.pq_key_id && e.u > Date.now() + 30 * 86400e3), JSON.stringify(kept));
  // A week later (the page's clock and the server's): a new pair, written with the new key
  // against the re-sealed record, and the pairs before it still open their offers.
  const week = 8 * 86400e3;
  a.server.clockAhead = week;
  b.run(`{ const real = Date.now.bind(Date); Date.now = () => real() + ${week}; }`);
  assert.equal(await b.run('_e2ePrekeyPass()'), 'rotated', b.notices.slice(-3).join(' | '));
  assert.equal(a.server.prekeyUpdates, updates + 1);
  assert.notEqual(a.server.bundle.signed_prekey.key_id, published.signed_prekey.key_id);
  assert.equal(a.server.refused.filter(m => m.type === 'e2e_prekeys_update').length, 0);
  for (const name of prekeySlots(a.server)) assert.ok(await opens(master, sess(name), a.server.sessions.get(name)), `${name} is sealed with the new key`);
  assert.deepEqual(prekeySlots(a.server).filter(name => !slots.includes(name)).length, 2, 'one new signed prekey and one new post-quantum prekey');
  assert.equal(await answerOffer(b, early), early.secret);
  assert.equal(await answerOffer(b, late), late.secret);
  assert.deepEqual(b.errors, []);
});

test('FBL-3-4 with prekey upkeep (FBL-1-4): a page locked by a key change stops its upkeep; a page still on the old key changes nothing', async () => {
  const a = await account();
  await publishPrekeys(a);
  const b = await browser(a.server, { code: a.code, kem: true }).signIn();
  assert.ok(await until(() => !!a.server.bundle.pq_prekey));
  assert.equal(await b.run('_e2ePrekeyPass()'), 'rotated');
  // Two more devices of the account. `quiet` hears nothing the server sends to all devices
  // (it keeps the old key in use); `other` is in the middle of an upkeep pass when the
  // change is made: the answer to its first request is still on its way.
  const quiet = await browser(a.server, { code: a.code, kem: true }).signIn();
  for (const deliver of [...a.server.clients].slice(1)) a.server.clients.delete(deliver);
  const other = await browser(a.server, { code: a.code, kem: true }).signIn();
  assert.ok(other.timers.some(t => t.ms === 1500), 'upkeep is planned at unlock');
  let release;
  const gate = new Promise(resolve => { release = resolve; });
  a.server.faults.before = async m => { if (m.type === 'e2e_prekey_status' && other.frames.includes(m)) await gate; };
  const sent = other.frames.length;
  const pass = other.run('_e2ePrekeyPass()');
  assert.ok(await until(() => framesOf(other, 'e2e_prekey_status', sent).length === 1));

  const before = a.server.prekeyUpdates;
  const code = await changeKeys(b);
  assert.equal(a.server.commits, 1, b.notices.slice(-4).join(' | '));
  assert.equal(other.E2E._lockReason, 'rekeyed', 'the other device is locked by the change');
  release();
  assert.equal(await pass, 'skip', 'the pass that was under way stops');
  // The pass planned at unlock, a pass asked for by another device's rotation, and one
  // started directly: none sends anything while the page is locked.
  const planned = other.timers.length;
  for (const timer of other.timers.filter(t => t.ms === 1500)) await timer.fn();
  await other.run(`e2eHandleEvent({ type: 'e2e_prekeys_changed' })`);
  assert.equal(await other.run('_e2ePrekeyPass()'), 'skip');
  await sleep(30);
  assert.equal(other.timers.length, planned, 'no further pass is planned');
  assert.deepEqual([framesOf(other, 'e2e_prekey_status', sent).length, framesOf(other, 'e2e_prekeys_update').length], [1, 0]);
  assert.equal(a.server.prekeyUpdates, before);

  // The page that kept the old key in use runs its pass: the record no longer opens for it,
  // so it makes a new pair and asks to publish it. The server takes nothing from it and
  // tells it why; the published pair and every stored record stay as they are.
  const stored = a.server.snapshot(), bundle = plain(a.server.bundle);
  assert.ok(quiet.E2E.keyReady && quiet.E2E._lockReason == null, 'still unlocked with the old key');
  assert.equal(await quiet.run('_e2ePrekeyPass()'), 'refused');
  assert.equal(framesOf(quiet, 'e2e_prekeys_update').length, 1);
  assert.equal(a.server.refused.filter(m => m.type === 'e2e_prekeys_update').length, 1);
  assert.equal(a.server.snapshot(), stored);
  assert.deepEqual(plain(a.server.bundle), bundle);
  assert.ok(quiet.said(/recovery code was changed on another device\. Reload CryptIRC/), quiet.notices.slice(-3).join(' | '));

  // With the new code the locked device works again, upkeep included.
  other.code = code;
  await other.unlock();
  assert.ok(other.ready(), other.errors.join('\n') + other.notices.slice(-3).join(' | '));
  assert.ok(other.timers.length > planned && other.timers.slice(planned).some(t => t.ms === 1500), 'upkeep is planned again');
  assert.equal(await other.run('_e2ePrekeyPass()'), 'ok');
  assert.equal(a.server.snapshot(), stored);
  assert.deepEqual([b.errors, other.errors], [[], []]);
});

test('FBL-3-4 with prekey upkeep (FBL-1-4): a rotation in the middle of a key change is sealed again with everything else', async () => {
  const a = await account();
  await publishPrekeys(a);
  const b = await browser(a.server, { code: a.code, kem: true }).signIn();
  assert.ok(await until(() => !!a.server.bundle.pq_prekey));
  const carol = await contact();
  const early = await carol.offer(a.server.bundle);
  // The page's own upkeep runs while its key change is storing the re-sealed records: it
  // still works with the old key, publishes a new pair and replaces the record.
  let pass = null;
  a.server.faults.before = async m => { if (m.type === 'e2e_rekey_put' && !pass) { pass = b.run('_e2ePrekeyPass()'); await pass; } };
  const code = await changeKeys(b);
  assert.equal(await pass, 'rotated');
  assert.equal(a.server.commits, 1, b.notices.slice(-4).join(' | '));
  assert.equal(framesOf(b, 'e2e_rekey_commit').length, 2, 'the first commit named what the rotation wrote; it was sealed again');
  assert.ok(b.ready(), b.errors.join('\n') + b.notices.slice(-3).join(' | '));
  assert.notEqual(a.server.bundle.signed_prekey.key_id, 1, 'the new pair is published');
  const master = await masterOf(a.server.keyring.blob, code);
  const slots = prekeySlots(a.server);
  assert.equal(slots.length, 6, 'the record, both signed prekeys, the current and both post-quantum prekeys: ' + slots);
  for (const name of slots) assert.ok(await opens(master, sess(name), a.server.sessions.get(name)), `${name} opens with the new key`);
  for (const [ctx, blob] of everyRecord(a.server)) assert.ok(!await opens(a.master, ctx, blob), `${ctx.replace('\n', ' ')} no longer opens with the old key`);
  const late = await carol.offer(a.server.bundle);
  for (const page of [b, await browser(a.server, { code, kem: true }).signIn()]) {
    assert.equal(await answerOffer(page, early), early.secret, 'an offer against the pair from before the rotation');
    assert.equal(await answerOffer(page, late), late.secret, 'an offer against the pair published during the change');
  }
  assert.equal(await b.run('_e2ePrekeyPass()'), 'ok', 'upkeep goes on from the record written during the change');
  assert.deepEqual(b.errors, []);
});

test('FBL-3-4 with the kept keys of skipped lines (FBL-11-5): they move to the new key and rejoin their session; where no key opens them they are removed', async () => {
  const a = await account();
  // This browser kept the keys of two lines that were skipped in the chat with bob (they
  // may still arrive), from an earlier unlock.
  const skipped = { 'line-1': b64(rand(32)), 'line-2': b64(rand(32)) };
  const kept = { se: null, ad: null, skipped, skippedMeta: { 'line-1': { g: 0, n: 1 }, 'line-2': { g: 0, n: 2 } } };
  const slot = JSON.stringify('k:' + USER + ':bob'), list = 'cryptirc_e2e_skipkeys_' + USER;
  const seed = async disk => { disk.idb.set(slot, { blob: await sealV3(a.master, 'devskipped\nbob', kept) }); disk.ls.set(list, JSON.stringify(['bob'])); };
  const b = browser(a.server, { code: a.code });
  await seed(b.disk);
  await b.signIn();
  // Another device that is unlocked when the change is made (it is locked by it and still
  // holds the old key until the new code is entered), and a browser that is closed during
  // the change (it will have no old key).
  const open = browser(a.server, { code: a.code });
  await seed(open.disk);
  await open.signIn();
  const away = browser(a.server, { code: a.code });
  away.disk.idb.set('"pin:' + USER + '"', await tools._e2eKeyringPin(a.keyring));
  await seed(away.disk);

  const code = await changeKeys(b);
  assert.equal(a.server.commits, 1, b.notices.slice(-4).join(' | '));
  const master = await masterOf(a.server.keyring.blob, code);
  const record = b.disk.idb.get(slot);
  assert.ok(record && await opens(master, 'devskipped\nbob', record.blob), 'the kept keys are under the new key');
  assert.ok(!await opens(a.master, 'devskipped\nbob', record.blob), 'and no longer under the old one');
  assert.deepEqual(JSON.parse(await openV3(master, 'devskipped\nbob', record.blob)), kept);
  // The next time the chat is used on this page they are back in its session.
  assert.ok(await until(() => !!b.E2E.dmSessions.bob), 'the chat\'s session is loaded');
  const held = plain(await b.run(`_withRatchetLock('bob', async () => E2E.dmSessions.bob.skipped || null)`));
  assert.deepEqual(held, skipped, 'a line skipped before the change can still be opened when it arrives');

  // The device that was unlocked: locked now; with the new code its records move as well.
  assert.equal(open.E2E._lockReason, 'rekeyed');
  assert.ok(await opens(a.master, 'devskipped\nbob', open.disk.idb.get(slot).blob), 'untouched while the page is locked');
  open.code = code;
  await open.unlock();
  assert.ok(open.ready(), open.errors.join('\n') + open.notices.slice(-3).join(' | '));
  assert.ok(open.disk.idb.has(slot) && await opens(master, 'devskipped\nbob', open.disk.idb.get(slot).blob), 'moved on the device that followed with the old key still at hand');
  assert.ok(await until(() => !!open.E2E.dmSessions.bob));
  assert.deepEqual(plain(await open.run(`_withRatchetLock('bob', async () => E2E.dmSessions.bob.skipped || null)`)), skipped);
  // The browser that was closed: nothing it holds opens these records any more. They are
  // removed instead of staying on disk under the retired key.
  away.code = code;
  await away.signIn();
  assert.ok(away.ready(), away.errors.join('\n') + away.notices.slice(-4).join('\n'));
  assert.equal(away.disk.idb.has(slot), false, 'a record no key opens is removed');
  assert.ok(await until(() => !!away.E2E.dmSessions.bob));
  assert.deepEqual(plain(await away.run(`_withRatchetLock('bob', async () => E2E.dmSessions.bob.skipped || {})`)), {}, 'nothing rejoins there');
  // Later unlocks of the browser that moved them (its pin is the new keyring): a record that
  // opens stays; one that was left under the old key (the move stopped half way) is removed.
  const again = await browser(a.server, { code, disk: b.disk }).signIn();
  assert.ok(again.ready(), again.errors.join('\n'));
  assert.ok(again.disk.idb.has(slot) && await opens(master, 'devskipped\nbob', again.disk.idb.get(slot).blob), 'a record under the new key is kept');
  assert.deepEqual(JSON.parse(again.disk.ls.get(list)), ['bob']);
  await seed(again.disk);
  const stopped = await browser(a.server, { code, disk: again.disk }).signIn();
  assert.ok(stopped.ready(), stopped.errors.join('\n'));
  assert.equal(stopped.disk.idb.has(slot), false, 'a record left under the old key is removed at the next unlock');
  assert.deepEqual([b.errors, open.errors, away.errors, again.errors, stopped.errors], [[], [], [], [], []]);
});

// The list of chats a page protects from the senders that cannot encrypt (FBL-7,
// e2e_guard_names). It is not sealed data, so the server takes it from any page; the page
// itself must not report while a key change has locked it.
test('FBL-3-4 with the list of protected chats (FBL-7): a page locked by a key change reports nothing; after the new code its list is the same', async () => {
  const a = await account();
  const b = await browser(a.server, { code: a.code }).signIn();
  const other = await browser(a.server, { code: a.code }).signIn();
  const reports = page => framesOf(page, 'e2e_guard_names');
  other.run('_e2eGuardSync()');
  await sleep(20);
  assert.equal(reports(other).length, 1, 'an unlocked page reports');
  const names = ({ peers, channels, local }) => plain({ peers, channels, local });
  const first = names(reports(other)[0]);
  assert.ok(first.peers.some(k => /bob$/.test(k)) && first.channels.length === 1, JSON.stringify(first));
  const code = await changeKeys(b);
  assert.equal(a.server.commits, 1, b.notices.slice(-4).join(' | '));
  assert.equal(other.E2E._lockReason, 'rekeyed');
  assert.equal(other.run('_e2eGuardNames()'), null);
  other.run('_e2eGuardSync()');
  await sleep(20);
  assert.equal(reports(other).length, 1, 'nothing is reported while the page is locked');
  other.code = code;
  await other.unlock();
  assert.ok(other.ready(), other.errors.join('\n'));
  assert.deepEqual(names(other.run('_e2eGuardNames()')), first, 'the same chats are protected after the change');
  // (The page has sent this very list before and would not send it again for hours; its
  // note of that is cleared here to see the frame it sends when a report is due.)
  other.run('E2E._guardSent = null; _e2eGuardSync()');
  await sleep(20);
  assert.equal(reports(other).length, 2);
  assert.deepEqual(names(reports(other)[1]), first);
  assert.ok(/^[0-9a-f]{32}$/.test(reports(other)[0].device) && reports(other)[1].device === reports(other)[0].device,
    'this browser\'s id for the list is not changed by a key change');
  // The page that made the change reports the same list, and names the new keyring.
  b.run('_e2eGuardSync()');
  await sleep(20);
  assert.deepEqual(names(reports(b).at(-1)), first);
  assert.deepEqual([b.errors, other.errors], [[], []]);
});

// The draft kept for an update reload (FBL-6-5, app.js) is sealed with the account key in
// this tab's sessionStorage. The key change does not move it: one sealed with the key from
// before the change does not open afterwards and must count as "no draft".
const appFn = name => {
  const m = new RegExp('^(?:async )?function ' + name + '\\(', 'm').exec(APP);
  if (!m) return '';
  const line = APP.slice(m.index, APP.indexOf('\n', m.index));
  let depth = 0;
  for (const c of line) depth += c === '{' ? 1 : c === '}' ? -1 : 0;
  return depth === 0 && line.trimEnd().endsWith('}') ? line : APP.slice(m.index, APP.indexOf('\n}\n', m.index) + 2);
};
const DRAFT_FROM = APP.indexOf('\nvar _reloadDraft=null;'), DRAFT_TO = APP.indexOf('\n// Newest release first; each item tagged new|fix|sec.');
const DRAFT_CODE = DRAFT_FROM < 0 || DRAFT_TO < DRAFT_FROM ? '' : [appFn('_sealKey'), appFn('_sealAAD'), appFn('_sealText'), appFn('_unsealText'),
  appFn('_typedTextProtected'), appFn('_e2eChatHeld'), APP.slice(DRAFT_FROM + 1, DRAFT_TO + 1)].join('\n');
// A page of these tests with the message box and the draft code of app.js (run at page load).
function withMessageBox(b, tab) {
  const input = { value: '' };
  Object.assign(b.context, {
    sessionStorage: { getItem: k => tab.has(k) ? tab.get(k) : null, setItem: (k, v) => { tab.set(k, String(v)); }, removeItem: k => { tab.delete(k); } },
    document: { querySelectorAll: () => [], getElementById: id => id === 'msg-input' ? input : null },
    active: { conn_id: NET, target: 'bob' }, _heldSignalDraft: null, CHAN_LIST_CONN: '__chanlist', isUploadsConn: () => false,
    _e2eKnown: () => true, _isE2eConversation: t => t === 'bob', _e2eRealTarget: t => t,
    _sameConvAt: (c1, t1, c2, t2) => c1 === c2 && t1 === t2, _sameSignalDraftAt: (c1, t1, c2, t2) => c1 === c2 && t1 === t2,
  });
  b.run(DRAFT_CODE);
  b.input = input;
  b.restoreDraft = async () => { b.run(`_restoreReloadDraft(${JSON.stringify(NET)}, 'bob')`); await sleep(30); return input.value; };
  return b;
}
test('FBL-3-4 with the sealed reload draft (FBL-6-5): a draft sealed before a key change counts as no draft; drafts after it work', { skip: !DRAFT_CODE && 'this tree has no sealed reload draft' }, async () => {
  const a = await account();
  const SECRET = 'the door code is 4711', KEY = 'cryptirc_reload_draft', tab = new Map();
  // The page reloads for an update with a typed line for the encrypted chat with bob.
  const page = withMessageBox(browser(a.server, { code: a.code }), tab);
  await page.signIn();
  await page.run(`_saveReloadDraft(active, ${JSON.stringify(SECRET)})`);
  assert.ok(tab.has(KEY) && !tab.get(KEY).includes('4711'), 'the draft is stored sealed');
  page.close();
  // Before it is back, the recovery code is changed on another device.
  const elsewhere = await browser(a.server, { code: a.code }).signIn();
  const code = await changeKeys(elsewhere);
  assert.equal(a.server.commits, 1, elsewhere.notices.slice(-4).join(' | '));
  // The reloaded page (same browser, same tab) is locked until the new code is entered:
  // the draft cannot be judged yet and stays; nothing is shown.
  const reloaded = withMessageBox(browser(a.server, { code: a.code, disk: page.disk }), tab);
  await reloaded.vaultUnlock();
  assert.equal(reloaded.E2E._lockReason, 'rekeyed', reloaded.notices.slice(-3).join(' | '));
  assert.equal(await reloaded.restoreDraft(), '');
  assert.ok(tab.has(KEY), 'kept while encryption is locked');
  // With the new code: it does not open, so there is no draft. Nothing is put in the box,
  // nothing fails, and the record is gone.
  reloaded.code = code;
  await reloaded.unlock();
  assert.ok(reloaded.ready(), reloaded.errors.join('\n') + reloaded.notices.slice(-3).join(' | '));
  assert.equal(await reloaded.restoreDraft(), '', 'a draft that no longer opens is not shown');
  assert.equal(tab.has(KEY), false, 'and is dropped');
  assert.deepEqual(reloaded.errors, []);
  // A draft saved after the change is sealed with the new key and comes back as before.
  await reloaded.run(`_saveReloadDraft(active, 'see you at nine')`);
  assert.ok(tab.has(KEY) && !tab.get(KEY).includes('nine'));
  const again = withMessageBox(browser(a.server, { code, disk: reloaded.disk }), tab);
  await again.signIn();
  assert.equal(await again.restoreDraft(), 'see you at nine');
  assert.equal(tab.has(KEY), false);
  // And on the page that made the change itself, without a reload in between.
  const own = new Map(), changer = withMessageBox(browser(a.server, { code }), own);
  await changer.signIn();
  const next = await changeKeys(changer);
  assert.equal(a.server.commits, 2, changer.notices.slice(-4).join(' | '));
  await changer.run(`_saveReloadDraft(active, 'after my own change')`);
  const back = withMessageBox(browser(a.server, { code: next, disk: changer.disk }), own);
  await back.signIn();
  assert.equal(await back.restoreDraft(), 'after my own change');
});

// ═══ With an older engine as another device (pass its e2e.js as the second argument) ═════
test('FBL-3-4 with the mark of a shared key (FBL-4-3): a key made on the final storage keeps its mark through a key change; a claim the old key does not open is dropped', { skip: !constant('_e2ePskSealMade') && 'this tree has no shared-key mark' }, async () => {
  const a = await account();
  const b = await browser(a.server, { code: a.code }).signIn();
  assert.ok(b.ready(), b.errors.join('\n') + b.notices.join('\n'));
  // A key made on this (fully upgraded) page, and its record with the mark, as storeChannelKey writes it.
  // FBL group I: the record also says that a device of this account stored it (`v`, a second
  // sealed blob with a context of its own), and that moves to the new key in the same way.
  const made = plain(await b.run(`(async () => {
    const { keyB64 } = await generateChannelKey();
    const raw = base64ToBytes(keyB64), id = await _e2eRawKeyId(raw);
    return { keyB64, id, m: await _e2ePskSealMade('#made', id, 3), other: await _e2ePskSealMade('#elsewhere', id, 3),
      v: await _e2ePskSealOwn('#made', id, 3), otherV: await _e2ePskSealOwn('#elsewhere', id, 3), laterV: await _e2ePskSealOwn('#moved', id, 4),
      crossM: await _e2ePskSealMade('#crossed', id, 3), crossV: await _e2ePskSealOwn('#crossed', id, 3) };
  })()`));
  assert.match(made.m || '', /^e2e3\./, 'the page writes a mark for a key it made');
  assert.match(made.v || '', /^e2e3\./, 'and the "stored by this account" blob');
  a.server.channels.set('#made', await sealV3(a.master, chan('#made'), { k: made.keyB64, g: 3, m: made.m, v: made.v }));
  // The server pushes the record to the page, as after any write (round 2, FB2-11-1: a key
  // change carries the statements only for the key the page itself installed).
  b.context.__ev = { type: 'e2e_channel_key', channel: '#made', blob: a.server.channels.get('#made') };
  await b.run('e2eHandleEvent(__ev)'); await settle(b);
  // Claims that are no mark for their record: a genuine mark of another slot, one sealed
  // with some other key, and a value that is no blob at all. The same for `v` (another
  // slot or generation, another key, no blob), and each blob put in the other's field.
  a.server.channels.set('#moved', await sealV3(a.master, chan('#moved'), { k: made.keyB64, g: 3, m: made.other, v: made.laterV }));
  a.server.channels.set('#forged', await sealV3(a.master, chan('#forged'), { k: made.keyB64, g: 3,
    m: await sealV3(rand(32), 'chan-made\n#forged\n3\n' + made.id, { me: [] }),
    v: await sealV3(rand(32), 'chan-own\n#forged\n3\n' + made.id, {}) }));
  a.server.channels.set('#junk', await sealV3(a.master, chan('#junk'), { k: made.keyB64, g: 3, m: 7, v: true }));
  a.server.channels.set('#crossed', await sealV3(a.master, chan('#crossed'), { k: made.keyB64, g: 3, m: made.crossV, v: made.crossM }));
  a.server.channels.set('#other-slot', await sealV3(a.master, chan('#other-slot'), { k: made.keyB64, g: 3, v: made.otherV }));
  const claims = ['#moved', '#forged', '#junk', '#crossed', '#other-slot'];
  const info = (page, name) => page.run(`_e2eChanSlotInfo(${JSON.stringify(name)}, ${JSON.stringify(a.server.channels.get(name))})`).then(plain);
  // Does the page read the record's `v` (as the e2e_channel_key case of e2eHandleEvent does)?
  const own = (page, name) => page.run(`(async () => { const rec = await _e2eDecodeChanBlob(${JSON.stringify(a.server.channels.get(name))}, ${JSON.stringify(name)});
    try { return !!(await _e2ePskOpenOwn(rec, ${JSON.stringify(name)}, await _e2eRawKeyId(rec.raw))); } finally { rec.raw.fill(0); } })()`);
  assert.equal((await info(b, '#made')).made, true, 'before the change the mark opens');
  assert.equal(await own(b, '#made'), true, 'and so does `v`');
  for (const name of claims) { assert.equal((await info(b, name)).made, false, name); assert.equal(await own(b, name), false, name + ' (v)'); }

  const code = await changeKeys(b);
  assert.ok(code && code !== a.code, 'the key change went through:\n' + b.notices.slice(-4).join('\n'));
  const master = await masterOf(a.server.keyring.blob, code);
  const rec = JSON.parse(await openV3(master, chan('#made'), a.server.channels.get('#made')));
  assert.equal(rec.k, made.keyB64);
  assert.equal(rec.g, 3);
  assert.match(rec.m, /^e2e3\./, 'the record still carries a mark');
  assert.notEqual(rec.m, made.m, 'sealed again, not copied');
  const ctx = 'chan-made\n#made\n3\n' + made.id;
  assert.equal(await opens(master, ctx, rec.m), true, 'the mark opens with the new key');
  assert.equal(await opens(a.master, ctx, rec.m), false, 'and no longer with the old one');
  assert.deepEqual(JSON.parse(await openV3(master, ctx, rec.m)), JSON.parse(await openV3(a.master, ctx, made.m)), 'it says what it said');
  // `v` moved the same way, and still under its own context.
  const ownCtx = 'chan-own\n#made\n3\n' + made.id;
  assert.match(rec.v, /^e2e3\./, 'the record still carries `v`');
  assert.notEqual(rec.v, made.v, 'sealed again, not copied');
  assert.equal(await opens(master, ownCtx, rec.v), true, '`v` opens with the new key');
  assert.equal(await opens(a.master, ownCtx, rec.v), false, 'and no longer with the old one');
  assert.equal(await opens(master, ctx, rec.v), false, '`v` is no mark');
  assert.equal(await opens(master, ownCtx, rec.m), false, 'and the mark is no `v`');
  assert.deepEqual(JSON.parse(await openV3(master, ownCtx, rec.v)), JSON.parse(await openV3(a.master, ownCtx, made.v)), 'it says what it said');
  // The page that made the change, the same browser after a reload and a new browser with
  // the new code all read it as a marked key.
  const pages = [b, await browser(a.server, { code, disk: b.disk }).signIn(), await browser(a.server, { code }).signIn()];
  for (const page of pages) {
    assert.ok(page.ready(), page.errors.join('\n') + page.notices.join('\n'));
    assert.equal((await info(page, '#made')).made, true, 'the mark is read after the key change');
    assert.equal(await own(page, '#made'), true, '`v` is read after the key change');
    for (const name of claims) {
      assert.equal((await info(page, name)).made, false, name + ' is still no marked key');
      assert.equal(await own(page, name), false, name + ' still has no `v`');
    }
  }
  // A claim that was no mark (or no `v`) is not carried into the new record; the key itself is.
  for (const name of claims)
    assert.deepEqual(JSON.parse(await openV3(master, chan(name), a.server.channels.get(name))), { k: made.keyB64, g: 3 }, name);
  // A record without the field is sealed again exactly as it was.
  assert.deepEqual(JSON.parse(await openV3(master, chan('#secret'), a.server.channels.get('#secret'))), { k: b64(a.chanKey), g: 1 });
  assert.deepEqual(b.errors, []);
});

test('FBL-3-4, mixed versions: a page still on the older CryptIRC is locked out safely and works again after a reload', { skip: !OLDER && 'pass the path of an older e2e.js (e.g. of 0.5.49) as the second argument' }, async () => {
  const a = await account();
  const b = await browser(a.server, { code: a.code }).signIn();
  const old = await browser(a.server, { code: a.code, engine: OLDER }).signIn();
  assert.ok(old.ready(), 'the older engine opens the account: ' + old.errors.join('\n') + old.notices.join('\n'));
  // Before any key change the older page works as it always did (no "kr" is asked of it).
  old.E2E.state.dm.dave = { on: 1, n: 1 };
  await old.run('e2eSaveState()'); await settle(old);
  assert.deepEqual(a.server.refused, [], 'an account that never changed its key takes the older page\'s writes');
  const code = await changeKeys(b);
  assert.equal(a.server.commits, 1, b.notices.slice(-4).join(' | '));
  assert.equal(b.E2E.state.dm.dave?.on, 1, 'what the older page saved came along');
  const after = a.server.snapshot();
  // The older page is told through the event it knows; it checks its keyring and locks.
  assert.ok(await until(() => old.E2E.keyReady === false), 'the older page locked itself: ' + old.notices.slice(-3).join(' | '));
  assert.ok(old.said(/encryption keyring changed|does not match this browser.s trusted keyring/), old.notices.slice(-3).join(' | '));
  // Whatever it still tries to store is refused, with words it shows.
  old.context.__blob = await sealV3(a.master, sess('__spk__'), { spk_id: 9 });
  await old.run(`_e2eWs({ type: 'e2e_store_session', partner: '__spk__', blob: __blob })`);
  await sleep(30);
  assert.equal(a.server.snapshot(), after, 'the older page changed nothing');
  assert.ok(old.said(/Reload CryptIRC on this device, then enter the new recovery code/));
  // "Reload" = the current engine on the same browser storage: it asks for the new code and works.
  const reloaded = browser(a.server, { code, disk: old.disk });
  await reloaded.signIn();
  assert.ok(reloaded.prompts.some(p => /Enter the NEW recovery code/.test(p)), reloaded.notices.join(' | '));
  assert.ok(reloaded.ready(), reloaded.errors.join('\n') + reloaded.notices.slice(-4).join('\n'));
  assert.deepEqual(await identityOf(reloaded), a.me.pub);
  // An older engine on a browser with no saved state opens the changed account with the new
  // code (the stored formats are the ones it knows) …
  const fresh = await browser(a.server, { code, engine: OLDER }).signIn();
  assert.ok(fresh.E2E.keyReady, 'the older engine reads the changed account with the new code: ' + fresh.errors.join('\n') + fresh.notices.join('\n'));
  assert.deepEqual(await identityOf(fresh), a.me.pub);
  // … but cannot write to it until the page is reloaded, and is told so.
  const refusedBefore = a.server.refused.length;
  fresh.E2E.state.dm.erin = { on: 1, n: 1 };
  await fresh.run('e2eSaveState()');
  await sleep(50);
  assert.equal(a.server.snapshot(), after);
  assert.ok(a.server.refused.length > refusedBefore && fresh.said(/Reload CryptIRC on this device/), fresh.notices.slice(-3).join(' | '));
});

test('FBL-1-1, mixed versions: the phrase an older CryptIRC shows is the one labelled for it', { skip: !OLDER && 'pass the path of an older e2e.js as the second argument' }, async () => {
  const A = await makeIdentity(), B = await makeIdentity();
  const old = scratch(OLDER);
  const theirs = await old.safetyPhraseV2(...B.pub, ...A.pub);   // what the contact on the older version reads out
  assert.equal(theirs, await tools.safetyPhraseV2(...A.pub, ...B.pub), 'the labelled 12 words are exactly what the older version shows');
  assert.notEqual(theirs, (await tools.safetyPhraseV3(...A.pub, ...B.pub)).split(' ').slice(0, 12).join(' '), 'and they are not a part of the new phrase');
});
