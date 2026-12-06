#!/usr/bin/env node
// One-time prekey retirement and envelope counter limits (static/e2e.js).
// Defensive invariants over normal usage only. The REAL shipped functions are
// extracted and run in a bare vm context with an in-memory stand-in for the
// confirmed delete request (no socket, no network, no user data):
//  - an authenticated prekey ID becomes durable retry state in the SAME save that
//    commits the receive, and an uncommitted save restores the earlier state;
//  - retry state leaves a session only after the server confirmed the delete, so a
//    closed tab or dropped socket leaves it in the stored copy for the next load;
//  - retirement is idempotent and de-duplicated, bounded, carried into replacement
//    sessions, and never starts for a session that has not authenticated yet;
//  - ratchet counters are finite safe integers on both envelope formats.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import {fileURLToPath} from 'node:url';
import vm from 'node:vm';

const here = path.dirname(fileURLToPath(import.meta.url));
const SRC = fs.readFileSync(path.join(here, '..', 'static', 'e2e.js'), 'utf8');

function extract(name) {
  const m = new RegExp(`(?:^|\\n)((?:async )?function ${name}\\s*\\()`).exec(SRC);
  if (!m) throw new Error(`function ${name} not found in static/e2e.js`);
  const start = m.index + m[0].indexOf(m[1]);
  let depth = 0;
  for (let i = SRC.indexOf('{', start); i < SRC.length; i++) {
    if (SRC[i] === '{') depth++;
    else if (SRC[i] === '}' && --depth === 0) return SRC.slice(start, i + 1);
  }
  throw new Error(`could not brace-match ${name}`);
}
function extractConst(name) {
  const m = new RegExp(`\\nconst ${name}\\s*=[^\\n]*;`).exec(SRC);
  if (!m) throw new Error(`const ${name} not found in static/e2e.js`);
  return m[0];
}

let failures = 0, passes = 0;
async function check(label, fn) {
  try { await fn(); passes++; console.log('ok   ', label); }
  catch (e) { failures++; console.log('FAIL ', label, '—', e.message.split('\n')[0]); }
}

// In-memory server: the set of stored prekey slots and the delete replies.
const server = {slots: new Set(), mode: 'confirm', requests: [], pending: []};
const ctx = {
  console, Map, Set, Promise, Array, Object, Number, JSON,
  E2E: {keyReady: true, _lockGen: 1, identityKeys: {id: 1}, dmSessions: Object.create(null), _sessionCache: Object.create(null)},
  user: 'alice',
  _e2eUser: () => ctx.user,
  _e2eBootStale: (gen) => gen !== ctx.E2E._lockGen,
  // Stand-in for the request/acknowledge delete (`e2e_key_deleted`). A missing slot
  // is confirmed like the real store (NotFound is Ok). 'hold' models a socket that
  // dropped before the reply, 'refuse' a locked vault.
  _e2eDeleteSlot: (msg, stillPending) => {
    server.requests.push(msg.partner);
    if (stillPending && !stillPending()) return Promise.resolve(false);
    if (server.mode === 'refuse') return Promise.resolve(false);
    const finish = () => { server.slots.delete(msg.partner); return true; };
    if (server.mode === 'hold') return new Promise((resolve) => server.pending.push(() => resolve(finish())));
    return Promise.resolve(finish());
  },
};
vm.createContext(ctx);
const names = ['_e2eCounterOk', '_e2eOtpkIdOk', '_e2eEnvelopeOk', '_e2eOtpkRetireList', '_e2eSetOtpkRetire',
  '_e2eStageOtpkRetire', '_e2eCarryOtpkRetire', '_e2eForgetOtpkRetire', '_e2eRetireOneTimePrekeys',
  '_e2eRetryOtpkRetirements', '_e2eRecordAlternateStart', '_e2eSameSessionIdentity'];
const missing = [];
try { vm.runInContext(extractConst('E2E_OTPK_RETIRE_MAX'), ctx); } catch (_) { missing.push('E2E_OTPK_RETIRE_MAX'); }
for (const n of names) { try { vm.runInContext(extract(n), ctx); } catch (_) { missing.push(n); } }
vm.runInContext('E2E._otpkRetiring = new Map();', ctx);
await check('the retirement and counter helpers ship in static/e2e.js', () => assert.deepEqual(missing, []));
const run = (code) => vm.runInContext(code, ctx);
// Values built inside the vm realm have that realm's prototypes; compare plain data.
const eq = (actual, expected, msg) => assert.deepEqual(JSON.parse(JSON.stringify(actual ?? null)), expected, msg);
// Source text of a shipped function up to the next top-level function (structural checks;
// parameter defaults may contain braces, so brace matching is not used here).
function section(name) {
  const m = new RegExp(`\\n(?:async )?function ${name}\\s*\\(`).exec(SRC);
  if (!m) throw new Error(`function ${name} not found in static/e2e.js`);
  const rest = SRC.slice(m.index + 1);
  const next = rest.slice(1).search(/\n(?:async )?function [A-Za-z_$]/);
  return next < 0 ? rest : rest.slice(0, next + 1);
}
const call = (fn, ...args) => ctx[fn](...args);
const max = run('E2E_OTPK_RETIRE_MAX');

function reset() {
  server.slots = new Set(); server.mode = 'confirm'; server.requests = []; server.pending = [];
  ctx.user = 'alice';
  ctx.E2E.keyReady = true; ctx.E2E._lockGen = 1; ctx.E2E.identityKeys = {id: 1};
  ctx.E2E.dmSessions = Object.create(null); ctx.E2E._sessionCache = Object.create(null);
  ctx.E2E._glareAlt = undefined;
  run('E2E._otpkRetiring = new Map();');
}
// What saveSession seals: the session without its memory-only fields.
const sealed = (session) => {
  const {skipped, skippedMeta, recent, restartPrev, _storeRevision, ...persist} = session;
  return JSON.parse(JSON.stringify(persist));
};
const session = (extra = {}) => ({RK: 'rk', nick: 'bob', epoch: 3, ...extra});
const settle = () => new Promise((resolve) => setImmediate(resolve));

// ── Structural invariants of the shipped commit path ───────────────────────────
await check('the durable receive stages retirement before its save and never deletes the marker itself', () => {
  const body = section('_ratchetDecryptInner');
  const stage = body.indexOf('_e2eStageOtpkRetire(session)');
  const save = body.indexOf('await saveSession(nick,session');
  const retire = body.indexOf('_e2eRetireOneTimePrekeys(nick,session)');
  assert.ok(stage > 0 && save > stage && retire > save, 'stage -> save -> retire order');
  assert.ok(/catch \(error\) \{[\s\S]{0,200}undoRetire\(\);/.test(body), 'an uncommitted save restores the marker');
  assert.ok(/if \(durable\) _e2eRetireOneTimePrekeys/.test(body), 'retirement only after a durable save');
  assert.ok(!/delete session\.pendingOtpkId/.test(body), 'no direct marker removal');
  assert.ok(!/e2e_delete_session/.test(body), 'no unconfirmed fire-and-forget delete');
});
await check('the X3DH establish step keeps the private prekey (marker only, no delete)', () => {
  const body = section('_e2eEstablishInner').replace(/\/\/[^\n]*/g, '');   // code only
  assert.ok(/sess\.pendingOtpkId = consumedOtpkId/.test(body));
  assert.ok(!/e2e_delete_session|_e2eRetireOneTimePrekeys|_e2eStageOtpkRetire/.test(body),
    'no prekey slot is touched before a ciphertext authenticates');
});
await check('history snapshots return before the durable branch (they never retire)', () => {
  const body = section('_ratchetDecryptInner');
  assert.ok(body.indexOf('if (historySave) { historySave(session); return; }') < body.indexOf('_e2eStageOtpkRetire(session)'));
});
await check('saveSession carries retirements into a replacement before sealing', () => {
  const body = section('saveSession');
  const carry = body.indexOf('_e2eCarryOtpkRetire(previous, session)');
  assert.ok(carry > 0 && carry < body.indexOf('...persist } = session'));
});
await check('a restore (page load or post-reconnect re-sync) retries due retirements', () => {
  assert.ok(/_e2eRetryOtpkRetirements\(\);\s*\}\s*(?:\/\/[^\n]*\s*)*$/.test(section('_e2eRestoreSessions')));
});

// ── Staging and undo ────────────────────────────────────────────────────────────
await check('staging moves an authenticated pending ID into the sealed list', () => {
  reset();
  const s = session({pendingOtpkId: 77});
  call('_e2eStageOtpkRetire', s);
  assert.equal(Object.hasOwn(s, 'pendingOtpkId'), false);
  eq(sealed(s).otpkRetire, [77]);
});
await check('an uncommitted save restores the exact earlier fields', () => {
  for (const before of [{pendingOtpkId: 5}, {pendingOtpkId: 5, otpkRetire: [9]}, {otpkRetire: [9]}, {}]) {
    const s = session(structuredClone(before));
    const snapshot = JSON.parse(JSON.stringify(s));
    call('_e2eStageOtpkRetire', s)();
    eq(s, snapshot);
  }
});
await check('staging is idempotent and keeps earlier unconfirmed IDs', () => {
  const s = session({pendingOtpkId: 4, otpkRetire: [4, 8]});
  call('_e2eStageOtpkRetire', s);
  call('_e2eStageOtpkRetire', s);
  eq(s.otpkRetire, [4, 8]);
});
await check('a session without either field stays unchanged (older blobs)', () => {
  const s = session();
  call('_e2eStageOtpkRetire', s);
  eq(Object.keys(s).sort(), ['RK', 'epoch', 'nick']);
});

await check('an authenticated alternate start records replay and retirement before deleting its prekey', async () => {
  reset();
  server.slots.add('__otpk__81');
  server.mode = 'hold';
  const main = session({establishEph: 'main'});
  const alternate = session({establishEph: 'alternate', pendingOtpkId: 81});
  ctx.E2E.dmSessions.bob = main;
  ctx.E2E._glareAlt = {bob: alternate};
  let saved;
  ctx.saveSession = async (nick, updated) => {
    assert.equal(nick, 'bob');
    assert.deepEqual(server.requests, []);
    assert.equal(ctx.E2E.dmSessions.bob, main);
    saved = sealed(updated);
    ctx.E2E.dmSessions.bob = updated;
  };
  await call('_e2eRecordAlternateStart', 'bob', alternate);
  eq(saved.priorEstablishEphs, ['alternate']);
  eq(saved.otpkRetire, [81]);
  assert.equal(saved.establishEph, 'main');
  assert.deepEqual(server.requests, ['__otpk__81']);
  for (const reply of server.pending.splice(0)) reply();
  await settle();
  assert.equal(server.slots.has('__otpk__81'), false);
});

await check('an alternate start keeps its prekey when the installed-session save fails', async () => {
  reset();
  server.slots.add('__otpk__82');
  const main = session({establishEph: 'main'});
  const alternate = session({establishEph: 'alternate', pendingOtpkId: 82});
  ctx.E2E.dmSessions.bob = main;
  ctx.saveSession = async () => { throw new Error('test storage unavailable'); };
  await call('_e2eRecordAlternateStart', 'bob', alternate);
  assert.equal(ctx.E2E.dmSessions.bob, main);
  assert.equal(alternate.pendingOtpkId, 82);
  assert.deepEqual(server.requests, []);
  assert.equal(server.slots.has('__otpk__82'), true);
});

// ── Authentication branch ───────────────────────────────────────────────────────
await check('a session that has not authenticated (pending only) issues no delete', async () => {
  reset();
  server.slots.add('__otpk__12');
  const s = session({pendingOtpkId: 12});
  ctx.E2E.dmSessions.bob = s;
  await call('_e2eRetireOneTimePrekeys', 'bob', s);
  call('_e2eRetryOtpkRetirements');
  await settle();
  assert.deepEqual(server.requests, []);
  assert.ok(server.slots.has('__otpk__12'));
  assert.equal(s.pendingOtpkId, 12);
});

// ── Confirmation and durability ───────────────────────────────────────────────
await check('a confirmed delete removes the ID from memory, then from the next sealed copy', async () => {
  reset();
  server.slots.add('__otpk__31');
  ctx.E2E._sessionCache.__otpk__31 = 'blob';
  const s = session({pendingOtpkId: 31});
  ctx.E2E.dmSessions.bob = s;
  call('_e2eStageOtpkRetire', s);
  const stored = sealed(s);                    // the durable commit
  await call('_e2eRetireOneTimePrekeys', 'bob', s);
  assert.deepEqual(server.requests, ['__otpk__31']);
  assert.equal(server.slots.has('__otpk__31'), false);
  assert.equal(ctx.E2E._sessionCache.__otpk__31, undefined);
  eq(stored.otpkRetire, [31], 'the earlier stored copy still carries it (harmless retry)');
  assert.equal(Object.hasOwn(sealed(s), 'otpkRetire'), false, 'the next save drops it');
});
await check('a refused delete keeps the retry state in memory and in the sealed copy', async () => {
  reset();
  server.mode = 'refuse';
  const s = session({otpkRetire: [44]});
  ctx.E2E.dmSessions.bob = s;
  await call('_e2eRetireOneTimePrekeys', 'bob', s);
  eq(s.otpkRetire, [44]);
  eq(sealed(s).otpkRetire, [44]);
});
await check('tab close before the reply: the stored copy still retires on the next load', async () => {
  reset();
  server.slots.add('__otpk__55');
  server.mode = 'hold';
  const s = session({pendingOtpkId: 55});
  ctx.E2E.dmSessions.bob = s;
  call('_e2eStageOtpkRetire', s);
  const stored = JSON.stringify(sealed(s));
  call('_e2eRetireOneTimePrekeys', 'bob', s);  // the request leaves; no reply yet
  await settle();
  eq(s.otpkRetire, [55], 'nothing forgotten without a confirmation');
  // The tab closes: memory is gone, the vault locks, a fresh page loads the blob.
  ctx.E2E._lockGen++;
  for (const reply of server.pending.splice(0)) reply();
  await settle();
  eq(s.otpkRetire, [55], 'a reply for a stale page changes nothing');
  reset();
  server.slots.add('__otpk__55');
  const loaded = {...JSON.parse(stored), nick: 'bob'};
  ctx.E2E.dmSessions.bob = loaded;
  call('_e2eRetryOtpkRetirements');
  await settle(); await settle();
  assert.equal(server.slots.has('__otpk__55'), false);
  assert.equal(Object.hasOwn(loaded, 'otpkRetire'), false);
});
await check('reconnect: a dropped request is retried by the next restore sweep', async () => {
  reset();
  server.mode = 'refuse';                      // socket closed: no confirmation
  server.slots.add('__otpk__66');
  const s = session({otpkRetire: [66]});
  ctx.E2E.dmSessions.bob = s;
  await call('_e2eRetireOneTimePrekeys', 'bob', s);
  eq(s.otpkRetire, [66]);
  server.mode = 'confirm';                     // re-authenticated socket
  call('_e2eRetryOtpkRetirements');
  await settle(); await settle();
  assert.equal(server.slots.has('__otpk__66'), false);
  assert.equal(Object.hasOwn(s, 'otpkRetire'), false);
});
await check('concurrent retirements of one ID share one request; a later retry is harmless', async () => {
  reset();
  server.mode = 'hold';
  const s = session({otpkRetire: [7]});
  ctx.E2E.dmSessions.bob = s;
  const a = call('_e2eRetireOneTimePrekeys', 'bob', s);
  const b = call('_e2eRetireOneTimePrekeys', 'bob', s);
  await settle();
  assert.deepEqual(server.requests, ['__otpk__7']);
  for (const reply of server.pending.splice(0)) reply();
  await Promise.all([a, b]);
  assert.equal(Object.hasOwn(s, 'otpkRetire'), false);
  // A stored copy that still lists it: deleting a missing slot is confirmed again.
  server.mode = 'confirm';
  const stale = session({otpkRetire: [7]});
  await call('_e2eRetireOneTimePrekeys', 'bob', stale);
  assert.equal(Object.hasOwn(stale, 'otpkRetire'), false);
  assert.equal(ctx.E2E._otpkRetiring.size, 0);
});
await check('an account switch or identity reset during the request forgets nothing', async () => {
  for (const change of [() => { ctx.user = 'carol'; }, () => { ctx.E2E.identityKeys = {id: 2}; }, () => { ctx.E2E.keyReady = false; }]) {
    reset();
    server.mode = 'hold';
    const s = session({otpkRetire: [90]});
    ctx.E2E.dmSessions.bob = s;
    const job = call('_e2eRetireOneTimePrekeys', 'bob', s);
    await settle();
    change();
    for (const reply of server.pending.splice(0)) reply();
    await job;
    eq(s.otpkRetire, [90]);
  }
});
await check('a confirmation also clears the installed copy and the glare alternate', async () => {
  reset();
  const committed = session({otpkRetire: [3, 4]});
  const installed = session({otpkRetire: [3]});
  const alt = session({otpkRetire: [3, 9]});
  ctx.E2E.dmSessions.bob = installed;
  ctx.E2E._glareAlt = {bob: alt};
  server.mode = 'refuse';
  await call('_e2eRetireOneTimePrekeys', 'bob', committed);
  server.mode = 'confirm';
  await call('_e2eRetireOneTimePrekeys', 'bob', {otpkRetire: [3]});
  await call('_e2eRetireOneTimePrekeys', 'bob', committed);
  assert.equal(Object.hasOwn(committed, 'otpkRetire'), false);
  assert.equal(Object.hasOwn(installed, 'otpkRetire'), false);
  eq(alt.otpkRetire, [9], 'other unconfirmed IDs are kept');
});

// ── Bounds, validation, carry-over ──────────────────────────────────────────────
await check('the list is de-duplicated, validated and bounded', () => {
  const list = call('_e2eOtpkRetireList', {otpkRetire: [1, 1, -1, 2.5, '3', null, Number.MAX_SAFE_INTEGER + 1, 0, 2]});
  eq(list, [1, 0, 2]);
  const many = call('_e2eOtpkRetireList', {otpkRetire: Array.from({length: max * 10}, (_, i) => i)});
  assert.equal(many.length, max);
  eq(call('_e2eOtpkRetireList', {otpkRetire: 'x'}), []);
  eq(call('_e2eOtpkRetireList', null), []);
});
await check('a replacement session inherits unconfirmed retirements', () => {
  const previous = session({otpkRetire: [11, 12]});
  const next = session({otpkRetire: [12, 13], epoch: 4});
  call('_e2eCarryOtpkRetire', previous, next);
  eq(next.otpkRetire, [12, 13, 11]);
  const plain = session({epoch: 5});
  call('_e2eCarryOtpkRetire', session(), plain);
  assert.equal(Object.hasOwn(plain, 'otpkRetire'), false, 'nothing is added when there is nothing to carry');
  call('_e2eCarryOtpkRetire', next, next);
  eq(next.otpkRetire, [12, 13, 11]);
});
await check('prekey IDs are non-negative safe integers', () => {
  for (const ok of [0, 1, 0xffffffff, Number.MAX_SAFE_INTEGER]) assert.equal(call('_e2eOtpkIdOk', ok), true, String(ok));
  for (const bad of [-1, 1.5, '1', null, undefined, NaN, Infinity, Number.MAX_SAFE_INTEGER + 2]) {
    assert.equal(call('_e2eOtpkIdOk', bad), false, String(bad));
  }
});

// ── Finite counter limits ───────────────────────────────────────────────────────
const D = 'B'.repeat(88), C = 'A'.repeat(32);
const compact = (n, p) => ({h: {d: D, p, n}, c: C});
const legacy = (n, pn) => ({header: {dh: D, pn, n}, ciphertext: C});
await check('counters accept 0 through MAX_SAFE_INTEGER - 1 only', () => {
  for (const ok of [0, 1, 1000, Number.MAX_SAFE_INTEGER - 1]) assert.equal(call('_e2eCounterOk', ok), true, String(ok));
  for (const bad of [-1, 0.5, Number.MAX_SAFE_INTEGER, Number.MAX_SAFE_INTEGER + 1, Infinity, NaN, '1', null, undefined, 1n]) {
    assert.equal(call('_e2eCounterOk', bad), false, String(bad));
  }
});
await check('both envelope formats take the same counter limits', () => {
  for (const make of [compact, legacy]) {
    assert.equal(call('_e2eEnvelopeOk', make(0, 0)), true);
    assert.equal(call('_e2eEnvelopeOk', make(41, 7)), true);
    assert.equal(call('_e2eEnvelopeOk', make(Number.MAX_SAFE_INTEGER - 1, 0)), true);
    for (const [n, p] of [[Number.MAX_SAFE_INTEGER, 0], [0, Number.MAX_SAFE_INTEGER], [-1, 0], [0, 1.5], ['1', 0], [0, undefined]]) {
      assert.equal(call('_e2eEnvelopeOk', make(n, p)), false, `${make.name} n=${n} p=${p}`);
    }
  }
});
await check('normal envelopes keep their field-length rules', () => {
  assert.equal(call('_e2eEnvelopeOk', {h: {d: 'B'.repeat(39), p: 0, n: 0}, c: C}), false);
  assert.equal(call('_e2eEnvelopeOk', {h: {d: D, p: 0, n: 0}, c: 'A'.repeat(23)}), false);
  assert.equal(call('_e2eEnvelopeOk', {h: {d: D, p: 0, n: 0}, ciphertext: C}), false, 'compact takes c');
  assert.equal(call('_e2eEnvelopeOk', {header: [], ciphertext: C}), false);
  assert.equal(call('_e2eEnvelopeOk', null), false);
});
await check('the decrypt chokepoint re-checks the envelope before ratchet arithmetic', () => {
  const body = section('_ratchetDecryptInner');
  assert.ok(body.indexOf('_e2eEnvelopeOk(envelope)') < body.indexOf('const live ='));
});

console.log(`\n${passes} passed, ${failures} failed`);
process.exit(failures ? 1 : 0);
