// Round-2 audit, area 11 (fixer P): /encrypt new-recovery-code, the change of the E2E master
// key and recovery code.
//   FB2-11-1  the change sealed as authentic, under the NEW key, whatever opened with the OLD
//             key (settings, shared-key statements) — also what this page had never seen
//   FB2-11-2  "nothing changes until the app says it is done" was not true once the commit left
//   FB2-11-3  devices that do not hold the unlocked key at the commit lose their local data,
//             including the kept keys of skipped lines: the texts said "closed page" only
//   FB2-11-4  abandoned staging areas (server side: src/e2e_rekey.rs, Rust tests)
//   FB2-11-5  the server is the only messenger to the other devices: a number to compare
//   FB2-11-6  settings changed on the changing page while the change ran were lost
//
// Offline, like scripts/test-e2e-fbl-G.mjs (whose fixtures are copied here): the shipped
// static/e2e.js runs whole in a node vm against an in-memory stand-in for the server.
// Usage: node scripts/test-e2e-fb2-P.mjs [static dir]
// (the argument lets the same checks run against the tree before the fix).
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

// ── Helpers of this file ─────────────────────────────────────────────────────────────────
// The server pushes a channel-key record to the page (as after a write by another device).
const pushChannelKey = async (b, channel, blob) => { b.context.__ev = { type: 'e2e_channel_key', channel, blob }; await b.run('e2eHandleEvent(__ev)'); await settle(b); };
// A shared key made on the page, with the mark and `v` as storeChannelKey writes them.
const madeOnPage = async (b, slot, g) => plain(await b.run(`(async () => {
  const { keyB64 } = await generateChannelKey();
  const id = await _e2eRawKeyId(base64ToBytes(keyB64));
  return { keyB64, id, m: await _e2ePskSealMade(${JSON.stringify(slot)}, id, ${g}), v: await _e2ePskSealOwn(${JSON.stringify(slot)}, id, ${g}) };
})()`));
const keyIdOf = async raw => b64(new Uint8Array(await subtle.digest('SHA-256', raw)));
const madeCtx = (slot, g, id) => `chan-made\n${slot}\n${g}\n${id}`, ownCtx = (slot, g, id) => `chan-own\n${slot}\n${g}\n${id}`;
const sealedState = async (server, master) => JSON.parse(await openV3(master, sess('__state__'), server.sessions.get('__state__')));
const fingerprintLines = async b => { const n = b.notices.length; await b.command('fingerprint'); return b.notices.slice(n).join('\n'); };

// ═══ FB2-11-1 ════════════════════════════════════════════════════════════════════════════
test('FB2-11-1: shared-key statements made with the OLD key for a key this page never installed are not sealed with the new key', async () => {
  const a = await account();
  const b = await browser(a.server, { code: a.code }).signIn();
  assert.ok(b.ready(), b.errors.join('\n') + b.notices.join('\n'));
  // A key made on the page, delivered to it as the server does after a write: the page
  // installs it and reads both statements.
  const made = await madeOnPage(b, '#made', 3);
  assert.match(made.m || '', /^e2e3\./); assert.match(made.v || '', /^e2e3\./);
  await pushChannelKey(b, '#made', await sealV3(a.master, chan('#made'), { k: made.keyB64, g: 3, m: made.m, v: made.v }));
  assert.ok(b.E2E.channelKeys['#made'], 'the page installed the key');
  // The attack: someone who has the OLD master key (the old code) and can write the server's
  // storage makes a record for a key of his choice, with both statements sealed correctly
  // under the old key, and never shows it to the page.
  const evil = rand(32), evilId = await keyIdOf(evil);
  a.server.channels.set('#planted', await sealV3(a.master, chan('#planted'), { k: b64(evil), g: 1,
    m: await sealV3(a.master, madeCtx('#planted', 1, evilId), { me: [USER] }), v: await sealV3(a.master, ownCtx('#planted', 1, evilId), {}) }));
  // And for a slot the page does hold, he puts his key in place of the page's one, with statements.
  a.server.channels.set('#made', await sealV3(a.master, chan('#made'), { k: b64(evil), g: 3,
    m: await sealV3(a.master, madeCtx('#made', 3, evilId), { me: [USER] }), v: await sealV3(a.master, ownCtx('#made', 3, evilId), {}) }));
  const code = await changeKeys(b);
  assert.ok(code && a.server.commits === 1, 'the change went through: ' + b.notices.slice(-4).join(' | '));
  const master = await masterOf(a.server.keyring.blob, code);
  for (const [slot, g] of [['#planted', 1], ['#made', 3]]) {
    const rec = JSON.parse(await openV3(master, chan(slot), a.server.channels.get(slot)));
    assert.equal(rec.k, b64(evil), slot + ': the key itself is kept (it reads; sending waits for the user)');
    assert.equal(rec.m, undefined, `ATTACK (${slot}): the old-key holder's "made by this account" mark was sealed under the NEW key: ${rec.m}`);
    assert.equal(rec.v, undefined, `ATTACK (${slot}): the old-key holder's "stored by your own action" statement was sealed under the NEW key`);
    assert.equal(await opens(master, ownCtx(slot, g, evilId), rec.v || 'e2e3.AAAA'), false);
  }
  assert.ok(b.said(/encryption settings? that only the server's copy had .* not carried over/), b.notices.slice(-6).join('\n'));
  // A new browser with the new code: the planted key is not one it sends with by itself.
  const fresh = await browser(a.server, { code }).signIn();
  assert.ok(fresh.ready(), fresh.errors.join('\n') + fresh.notices.join('\n'));
  await sleep(30);
  assert.equal(await fresh.run(`typeof e2ePskSendConfirmed === 'function' && e2ePskSendConfirmed('#planted')`), false, 'the planted key is held for sending');
  assert.deepEqual(b.errors, []);
});

test('FB2-11-1: what the page itself installed keeps its statements through the change (with the same content)', async () => {
  const a = await account();
  const b = await browser(a.server, { code: a.code }).signIn();
  const made = await madeOnPage(b, '#made', 2);
  a.server.channels.set('#made', await sealV3(a.master, chan('#made'), { k: made.keyB64, g: 2, m: made.m, v: made.v }));
  await pushChannelKey(b, '#made', a.server.channels.get('#made'));
  // Same key and generation, but the mark rewritten with the old key to name other nicks.
  const other = await madeOnPage(b, '#renamed', 2);
  await pushChannelKey(b, '#renamed', await sealV3(a.master, chan('#renamed'), { k: other.keyB64, g: 2, m: other.m, v: other.v }));
  a.server.channels.set('#renamed', await sealV3(a.master, chan('#renamed'), { k: other.keyB64, g: 2,
    m: await sealV3(a.master, madeCtx('#renamed', 2, other.id), { me: ['mallory'] }), v: other.v }));
  const code = await changeKeys(b);
  const master = await masterOf(a.server.keyring.blob, code);
  const rec = JSON.parse(await openV3(master, chan('#made'), a.server.channels.get('#made')));
  assert.ok(await opens(master, madeCtx('#made', 2, made.id), rec.m), 'the mark of a key the page installed moves to the new key');
  assert.ok(await opens(master, ownCtx('#made', 2, made.id), rec.v), 'and so does `v`');
  const renamed = JSON.parse(await openV3(master, chan('#renamed'), a.server.channels.get('#renamed')));
  assert.equal(renamed.m, undefined, 'a mark that says something else than the page read is not carried');
  assert.ok(await opens(master, ownCtx('#renamed', 2, other.id), renamed.v), 'the `v` the page read is');
  // A record without either field, as before.
  assert.deepEqual(JSON.parse(await openV3(master, chan('#secret'), a.server.channels.get('#secret'))), { k: b64(a.chanKey), g: 1 });
  assert.ok(b.ready());
});

test('FB2-11-1: contacts, the identity statement and settings that weaken a chat, written with the OLD key while the change runs, are not sealed with the new key', async () => {
  const a = await account();
  const b = await browser(a.server, { code: a.code }).signIn();
  assert.ok(b.ready());
  const evil = await makeIdentity();
  // Planted with the OLD key into the server's settings once the change has begun: the
  // attacker's identity as bob's (verified) and as a new contact carol's, bob's chat turned
  // off, "send normally" for erin, automatic encryption off, another identity statement.
  // With higher versions, so that a merge takes them.
  const planted = await sealV3(a.master, sess('__state__'), { ...a.state, seq: 50,
    idfp: evil.idfp, idfpGeneration: 5,
    trust: { bob: { fp: evil.fp, ver: true, t: 1, n: 9 }, carol: { fp: evil.fp, ver: true, t: 1, n: 1 } },
    dm: { bob: { on: 0, n: 9 }, erin: { on: 1, po: 1, pt: 1, n: 9 }, '*acct': { off: 1, t: 1, n: 9 } },
    ch: { '#secret': { on: 0, g: 1, i: 'EVIL', n: 9 } } });
  let begun = false;
  a.server.faults.before = async m => { if (m.type === 'e2e_rekey_get' && !begun) { begun = true; a.server.sessions.set('__state__', planted); } };
  // The page itself has erin on (encrypted, not "send normally") and automatic encryption on.
  b.run(`_e2eStateOp('dm', 'erin', c => ({ on: 1, n: 2 })); _e2eStateOp('dm', '*acct', c => ({ off: 0, t: 1, n: 2 }))`);
  await settle(b);
  const code = await changeKeys(b);
  assert.ok(begun && code && a.server.commits === 1, b.notices.slice(-4).join(' | '));
  const st = await sealedState(a.server, await masterOf(a.server.keyring.blob, code));
  assert.equal(st.trust.carol, undefined, 'ATTACK: a contact pin this page never saw was sealed under the new key, verified');
  assert.equal(st.trust.bob.fp, a.bob.fp, 'ATTACK: bob\'s pinned key was replaced by the attacker\'s under the new key');
  assert.equal(st.trust.bob.ver, true, 'bob stays verified with his real key');
  assert.equal(st.idfp, a.me.idfp, 'ATTACK: another identity statement was sealed under the new key');
  assert.equal(st.dm.bob.on, 1, 'ATTACK: the chat with bob was turned off under the new key');
  assert.notEqual(st.dm.erin.po, 1, 'ATTACK: "send normally" for erin was sealed under the new key');
  assert.notEqual(st.dm['*acct']?.off, 1, 'ATTACK: automatic encryption was turned off under the new key');
  assert.equal(st.ch['#secret'].on, 1, 'ATTACK: the channel was turned off under the new key');
  assert.notEqual(st.ch['#secret'].i, 'EVIL', 'a key id this page never saw is not recorded');
  assert.ok(st.seq > 50, 'counters that only grow are taken (other devices follow the record)');
  assert.ok(b.said(/encryption settings that only the server's copy had .* not carried over/), b.notices.slice(-6).join('\n'));
  assert.ok(b.ready() && b.E2E.trustStore.bob.fingerprint === a.bob.fp && b.E2E.trustStore.bob.verified === true);
  assert.equal(b.E2E.trustStore.carol, undefined);
  // The advice for that case includes checking contacts again.
  assert.ok(b.said(/compare safety phrases with your contacts again \(\/encrypt verify <nick>\)/));
  assert.match(b.dialogs[0], /carried over as if your devices had stored it/);
});

test('FB2-11-1, stated limit: what the server\'s copy held when the change started is taken in, as at any load or save', async () => {
  const a = await account();
  const b = await browser(a.server, { code: a.code }).signIn();
  const evil = await makeIdentity();
  a.server.sessions.set('__state__', await sealV3(a.master, sess('__state__'), { ...a.state, seq: 50,
    trust: { ...a.state.trust, carol: { fp: evil.fp, ver: true, t: 1, n: 1 } } }));
  const code = await changeKeys(b);
  const st = await sealedState(a.server, await masterOf(a.server.keyring.blob, code));
  assert.equal(st.trust.carol?.fp, evil.fp, 'someone with the old key who wrote before the change is not told apart from your devices');
  assert.ok(b.said(/compare safety phrases with your contacts again/), 'the remedy is said');
});

test('FB2-11-1: other devices and tabs lose nothing they saved: another tab\'s copy counts as seen, a device that verified during the change keeps it', async () => {
  const a = await account();
  const b = await browser(a.server, { code: a.code }).signIn();
  const tab = await browser(a.server, { code: a.code, disk: b.disk }).signIn();
  const other = await browser(a.server, { code: a.code }).signIn();
  const erin = await makeIdentity();
  // Another tab of this browser pins erin (its save reaches this browser's own copy).
  tab.run(`_e2eStateOp('trust', 'erin', c => ({ fp: ${JSON.stringify(erin.fp)}, ver: false, t: 1, n: 1 }))`);
  await settle(tab);
  assert.ok(await until(() => !tab.E2E._stateOps?.length));
  // Another device verifies bob again while the change runs (after it began).
  let begun = false;
  a.server.faults.before = async m => {
    if (m.type !== 'e2e_rekey_get' || begun) return;
    begun = true;
    other.run(`_e2eStateOp('trust', 'bob', c => ({ ...c, ver: true, vt: 7, n: _e2eCount(c?.n) + 1 }))`);
  };
  const code = await changeKeys(b);
  assert.ok(begun && a.server.commits === 1, b.notices.slice(-4).join(' | '));
  const master = await masterOf(a.server.keyring.blob, code);
  let st = await sealedState(a.server, master);
  assert.equal(st.trust.erin?.fp, erin.fp, 'the other tab\'s pin is in the sealed settings');
  // The other device follows with the new code; its own copy brings its change back.
  await until(() => other.E2E._lockReason === 'rekeyed');
  other.code = code;
  await other.unlock();
  assert.ok(other.ready(), other.errors.join('\n') + other.notices.slice(-3).join('\n'));
  await other.run('e2eSaveState()'); await settle(other);
  st = await sealedState(a.server, master);
  assert.equal(st.trust.bob.vt, 7, 'what the other device saved during the change is back on the server');
  assert.deepEqual(a.server.refused.filter(m => m.partner === '__state__' && m.kr === sha256hex(a.server.keyring.blob)), []);
});

test('FB2-11-1: an honest change is unaffected: what the server adds that protects more is kept, nothing is reported', async () => {
  const a = await account();
  const b = await browser(a.server, { code: a.code }).signIn();
  // Another device turned a chat on and marked bob\'s identity as seen with post-quantum keys.
  a.server.sessions.set('__state__', await sealV3(a.master, sess('__state__'), { ...a.state, seq: 9,
    trust: { bob: { ...a.state.trust.bob, pq: 1, n: 3 } }, dm: { ...a.state.dm, erin: { on: 1, n: 1 } } }));
  const code = await changeKeys(b);
  const st = await sealedState(a.server, await masterOf(a.server.keyring.blob, code));
  assert.equal(st.dm.erin?.on, 1, 'a chat turned on elsewhere is kept');
  assert.equal(st.trust.bob.pq, 1, 'and the post-quantum mark of the same identity');
  assert.equal(st.trust.bob.ver, true);
  assert.ok(!b.said(/not carried over/), b.notices.slice(-6).join('\n'));
  assert.ok(b.ready());
});

// ═══ FB2-11-6 ════════════════════════════════════════════════════════════════════════════
test('FB2-11-6: a settings change made on the changing page while the change runs is saved, under the new key', async () => {
  for (const when of ['e2e_rekey_commit', 'e2e_rekey_put']) {
    const a = await account();
    const b = await browser(a.server, { code: a.code }).signIn();
    let done = false;
    a.server.faults.before = async m => {
      if (m.type !== when || done) return;
      done = true;
      // The user turns encryption on for a chat with dave just now (or an automatic step does).
      b.run(`_e2eStateOp('dm', 'dave', c => ({ on: 1, n: _e2eCount(c?.n) + 1 }))`);
    };
    const code = await changeKeys(b);
    assert.ok(done && a.server.commits === 1, when + ': ' + b.notices.slice(-4).join(' | '));
    await settle(b);
    const st = await sealedState(a.server, await masterOf(a.server.keyring.blob, code));
    assert.equal(st.dm.dave?.on, 1, `${when}: the change made during the key change was lost (the server's settings do not have it)`);
    assert.equal(b.E2E.state.dm.dave?.on, 1, when + ': and the page has it');
    assert.deepEqual(a.server.refused.filter(m => m.partner === '__state__'), [], when + ': no settings save was refused for naming the old keyring');
    assert.ok(b.ready());
  }
});

test('FB2-11-6: when the change does not go through, the settings changed meanwhile are saved with the current key', async () => {
  const a = await account();
  const b = await browser(a.server, { code: a.code }).signIn();
  let done = false;
  a.server.faults.before = async m => {
    if (m.type !== 'e2e_rekey_commit' || done) return;
    done = true;
    b.run(`_e2eStateOp('dm', 'dave', c => ({ on: 1, n: _e2eCount(c?.n) + 1 }))`);
    a.server.rekey = null;   // the server lost the change (a restart): the commit is refused
  };
  await changeKeys(b);
  assert.ok(b.said(/Nothing was changed/), b.notices.slice(-3).join(' | '));
  await settle(b);
  assert.ok(await until(() => !b.E2E._stateOps?.length));
  const st = await sealedState(a.server, a.master);
  assert.equal(st.dm.dave?.on, 1, 'saved with the old (still current) key');
  assert.ok(b.ready() && b.E2E._statePaused !== true);
});

// ═══ FB2-11-2 ════════════════════════════════════════════════════════════════════════════
test('FB2-11-2: the texts no longer promise that nothing changes until "done"; the page says at once when the change is made', async () => {
  const a = await account();
  const b = await browser(a.server, { code: a.code }).signIn();
  await changeKeys(b);
  assert.ok(a.server.commits === 1);
  assert.doesNotMatch(b.dialogs[0], /Nothing changes until the app says it is done/, 'the dialog promised that a closed page leaves the old code valid');
  assert.match(b.dialogs[0], /keep BOTH codes until this page says Done/);
  assert.ok(b.prompts.some(p => /^Copy this NEW E2E recovery code.*Keep BOTH codes until this page says Done/.test(p)), b.prompts.join('\n'));
  assert.ok(!b.prompts.some(p => /Until then your current code stays valid/.test(p)));
  const made = b.notices.findIndex(n => /The change is made: only the NEW recovery code opens this account now/.test(n));
  const done = b.notices.findIndex(n => /^🔐 Done\./.test(n));
  assert.ok(made >= 0 && done > made, 'said as soon as the server decided, before the page moved its own data:\n' + b.notices.join('\n'));
});

// ═══ FB2-11-5 ════════════════════════════════════════════════════════════════════════════
test('FB2-11-5: a number every device shows, so a device the server keeps on the old key can be found', async () => {
  const a = await account();
  const b = await browser(a.server, { code: a.code }).signIn();
  // A server that knows the old code keeps another device on the old data: it simply never
  // tells it of the change (here: a copy of the account that this device talks to).
  const copy = makeServer({ keyring: { ...a.server.keyring }, identity: a.server.identity, floor: a.server.floor,
    sessions: new Map(a.server.sessions), channels: new Map(a.server.channels) });
  const kept = await browser(copy, { code: a.code }).signIn();
  assert.ok(kept.ready());
  assert.match(await fingerprintLines(b), /Recovery code changes on this account, as this browser knows it: 0/);
  const code = await changeKeys(b);
  assert.ok(b.said(/recovery code has now been changed 1 time, and \/encrypt fingerprint shows that number on every device that has the new code/), b.notices.slice(-6).join('\n'));
  assert.match(await fingerprintLines(b), /as this browser knows it: 1/);
  const other = await browser(a.server, { code }).signIn();
  assert.match(await fingerprintLines(other), /as this browser knows it: 1/, 'a device with the new code');
  assert.ok(kept.ready(), 'the device kept on the old key still works, with nothing to tell it');
  assert.match(await fingerprintLines(kept), /as this browser knows it: 0/, 'but it shows the smaller number');
});

// ═══ FB2-11-3 ════════════════════════════════════════════════════════════════════════════
test('FB2-11-3: a device that was locked (not closed) during the change is told what it lost, kept keys of skipped lines included', async () => {
  const a = await account();
  const b = await browser(a.server, { code: a.code }).signIn();
  const locked = await browser(a.server, { code: a.code }).signIn();
  await locked.run('e2eOnVaultLocked({ deviceOnly: true })'); await settle(locked);
  assert.equal(locked.E2E.keyReady, false);
  const code = await changeKeys(b);
  assert.match(b.dialogs[0], /not unlocked while you do this \(page closed, locked or still loading\)/);
  assert.match(b.dialogs[0], /the keys it kept for messages that had not arrived yet/);
  locked.code = code;
  await locked.vaultUnlock();
  if (!locked.ready()) await locked.unlock();
  assert.ok(locked.ready(), locked.errors.join('\n') + locked.notices.slice(-4).join('\n'));
  assert.ok(locked.said(/The new recovery code is active on this browser\. Encrypted chats were not unlocked on this browser when the code was changed.*the keys it kept for messages that had not arrived yet/), locked.notices.slice(-3).join('\n'));
});

test('FB2-11-2: a page closed after the commit left: the browser says on its next load that the change went through, and asks for the NEW code', async () => {
  const a = await account();
  const b = await browser(a.server, { code: a.code }).signIn();
  // The page is closed the moment the commit is on its way; the server completes it.
  a.server.faults.before = async m => { if (m.type === 'e2e_rekey_commit') { b.close(); a.server.faults.loseCommitAnswer = true; } };
  b.answerDialogs.push(true);
  void b.command('new-recovery-code');
  assert.ok(await until(() => a.server.commits === 1, 8000), 'the server made the change');
  const code = b.newCode;
  const again = browser(a.server, { code, disk: b.disk });
  await again.vaultUnlock();
  assert.equal(again.E2E.keyReady, false);
  assert.ok(again.said(/Your change of the recovery code went through, but the page was closed before it said Done\. Only the NEW recovery code opens this account now/),
    'the reloaded page says that the change went through: ' + again.notices.join(' | '));
  assert.ok(!again.said(/changed on another device or in another tab/), 'not "changed on another device … if you did not change it, do not enter a code"');
  await again.unlock();
  assert.ok(again.ready(), again.errors.join('\n') + again.notices.slice(-3).join('\n'));
  assert.ok(again.prompts.some(p => /^Your change of the recovery code went through/.test(p)));
  assert.equal(again.disk.ls.get('cryptirc_e2e_rekey_sent_' + USER), undefined, 'settled');
});
