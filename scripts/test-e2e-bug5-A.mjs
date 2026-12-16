// BUG5-A (test matrix P11): an encrypted (sealed) reaction made on one device of an account
// shows on the account's other open devices too, so a tap there takes it back instead of
// adding it a second time. The other device opens the IRC echo of its own `e2r1:` line with
// the keys its sending-chain update crossed, bound to the ciphertext digest the sending device
// recorded in the session (as own message echoes already were); a shared-key one opens with
// the shared key.
// Offline: static/e2e.js and static/reactions.js run in node vm contexts with disposable
// WebCrypto keys and stubs for the page (no server, browser, network or user data).
// Usage: node scripts/test-e2e-bug5-A.mjs [path/to/e2e.js] [path/to/reactions.js]
import assert from 'node:assert/strict';
import { webcrypto } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import vm from 'node:vm';

const ENGINE = readFileSync(process.argv[2] || new URL('../static/e2e.js', import.meta.url), 'utf8');
const REACTIONS = readFileSync(process.argv[3] || new URL('../static/reactions.js', import.meta.url), 'utf8');
const NET = '0f7e3c1a-1111-4222-8333-944455556666';
const PEER = `@${NET}:bob`;
const b64 = bytes => Buffer.from(bytes).toString('base64');
const rand = n => webcrypto.getRandomValues(new Uint8Array(n));
const tick = () => new Promise(resolve => setImmediate(resolve));
// emoji: an index into reactions.js CHAT_REACTION_EMOJI (0 ❤️, 1 👍).
const plain = (emoji, remove = 0) => JSON.stringify({ v: 1, ref: 'a'.repeat(32), emoji, remove });

// One device of alice's account: e2e.js with an established, verified Signal chat with bob.
function device(session) {
  const store = new Map();
  const context = vm.createContext({
    crypto: webcrypto, TextEncoder, TextDecoder, atob, btoa, console, currentUser: 'alice', structuredClone,
    localStorage: { getItem: k => store.has(k) ? store.get(k) : null, setItem: (k, v) => store.set(k, String(v)), removeItem: k => store.delete(k) },
    setTimeout: () => 0, clearTimeout: () => {}, getNick: () => 'alice', wsend: () => true,
    sysMsg: () => {}, _isServiceNick: () => false, _dmTarget: n => n, updateE2EIndicator: () => {},
  });
  context.window = context;
  const run = code => vm.runInContext(code, context);
  run(ENGINE);
  run(`E2E.keyReady = true; E2E.identityReady = true; E2E.state = { v: 1, seq: 1, idfp: 'own', trust: {}, ch: {}, dm: {} };`);
  context.E2E.dmSessions[PEER] = structuredClone(session);
  context.E2E.trustStore[PEER] = { fingerprint: 'fp' };
  // Not under test: storage, multi-tab locks, pinning and the nick → chat mapping.
  context.saveSession = async (nick, s) => { context.E2E.dmSessions[nick] = s; };
  context._e2eWriteDeviceSession = async () => {};
  context._e2eSessFp = async () => 'fp';
  context._e2eSessPinMismatch = () => false;
  context._withRatchetLock = (nick, fn) => fn();
  context._e2eDmKey = (nick, cid) => `@${cid}:${String(nick).toLowerCase()}`;
  context.e2eRememberDmHistory = async () => {};
  return { run, context };
}

async function chat() {
  const pair = await webcrypto.subtle.generateKey({ name: 'ECDH', namedCurve: 'P-256' }, true, ['deriveBits']);
  const dh = b64(new Uint8Array(await webcrypto.subtle.exportKey('raw', pair.publicKey)));
  return { nick: PEER, connId: NET, startEph: 'eph-' + b64(rand(6)), RK: b64(rand(32)), CKs: b64(rand(32)), CKr: b64(rand(32)),
    Ns: 7, Nr: 3, PN: 0, DHs: { pub: dh, priv: '{}' }, DHr: dh.replace(/^B./, 'BA'), identityAD: b64(rand(64)),
    skipped: {}, isInitiator: true, epoch: 4 };
}

// What the server tells the phone after the desktop sent ("e2e_session_moved"): the phone
// adopts the desktop's newer session copy (the real path: _e2eNoteSessionAdoption keeps the
// message keys the update crossed, with the digests the desktop recorded).
function adoptFrom(phone, desktop) {
  phone.context._e2eAdoptMovedInner = async peer => {
    const previous = phone.context.E2E.dmSessions[peer];
    const next = structuredClone(desktop.context.E2E.dmSessions[peer]);
    await phone.context._e2eNoteSessionAdoption(peer, previous, next);
    phone.context.E2E.dmSessions[peer] = next;
    if (phone.context.E2E._maybeMoved) delete phone.context.E2E._maybeMoved[peer];
    return true;
  };
}

test('the account\'s other device opens a Signal reaction made on this one (and only that)', async () => {
  const session = await chat();
  const desktop = device(session), phone = device(session);
  adoptFrom(phone, desktop);
  assert.equal(typeof phone.context.e2eReadOwnReactionEcho, 'function', 'e2e.js opens own reaction echoes');
  desktop.context.__pt = plain(1);
  const wire = await desktop.run(`e2eEncryptReaction('bob', __pt, ${JSON.stringify(NET)}, 'dm')`);
  assert.match(wire, /^e2r1:/);
  // The sending device recorded the reaction's digest in the (synced) session, as for messages.
  const env = desktop.run(`_e2eReactionEnvelope(${JSON.stringify(wire)}, E2E_REACTION_DM_PREFIX)`);
  desktop.context.__env = env;
  const digest = await desktop.run('_e2eSentDigest(__env)');
  assert.ok(desktop.context.E2E.dmSessions[PEER].sentDigests.some(d => Array.isArray(d) && d[2] === digest),
    'the reaction digest is in the session');
  const open = (dev, w, from = 'alice', target = 'bob') =>
    dev.run(`e2eReadOwnReactionEcho(${JSON.stringify(NET)}, ${JSON.stringify(target)}, ${JSON.stringify(from)}, ${JSON.stringify(w)})`);
  // Someone else's line under our name, or for another chat: never opened as ours.
  assert.equal(await open(phone, wire, 'mallory'), undefined, 'not from us');
  assert.equal(await open(phone, wire, 'alice', '#chan'), undefined, 'not a channel');
  // A changed ciphertext or header does not open.
  // Change a character in the middle: the last ones can carry only base64 padding bits, and
  // changing those leaves the same bytes (the forgery then opened, about 1 run in 50).
  const forged = wire.replace(/\.(\d+)\.([A-Za-z0-9_-]+)$/, (_, n, c) => `.${n}.${c.slice(0, 8)}${c[8] === 'A' ? 'B' : 'A'}${c.slice(9)}`);
  assert.equal(await open(phone, forged), undefined, 'a forged ciphertext');
  // The real echo opens on the phone, which never sent it.
  assert.equal(await open(phone, wire), plain(1));
  // Its ratchet did not move: what the desktop sends next still continues the same chain.
  assert.equal(phone.context.E2E.dmSessions[PEER].Ns, desktop.context.E2E.dmSessions[PEER].Ns);
  // Opened once: a replay of the same line finds no key any more.
  assert.equal(await open(phone, wire), undefined, 'a replayed echo');
});

test('a reaction is never readable as a message, nor a message as a reaction (AD)', async () => {
  const session = await chat();
  const desktop = device(session), phone = device(session);
  adoptFrom(phone, desktop);
  desktop.context.__pt = plain(0);
  const wire = await desktop.run(`e2eEncryptReaction('bob', __pt, ${JSON.stringify(NET)}, 'dm')`);
  const env = desktop.run(`_e2eReactionEnvelope(${JSON.stringify(wire)}, E2E_REACTION_DM_PREFIX)`);
  // Re-wrapped as an encrypted message line: its digest is recorded, but the AD differs.
  const asMessage = '[e2edm2]' + btoa(JSON.stringify(env));
  assert.equal(await phone.run(`e2eReadOwnEcho(${JSON.stringify(NET)}, 'bob', {from: 'alice', text: ${JSON.stringify(asMessage)}}, true)`), undefined);
  // A real message: opens as a message, not as a reaction.
  const phone2 = device(session), desktop2 = device(session);
  adoptFrom(phone2, desktop2);
  const msgEnv = await desktop2.run(`_e2eEncryptAndCommit(${JSON.stringify(PEER)}, 'hello', false, null, null)`);
  const reactionWire = desktop2.run(`_e2eReactionWire(E2E_REACTION_DM_PREFIX, ${JSON.stringify(msgEnv)})`);
  assert.equal(await phone2.run(`e2eReadOwnReactionEcho(${JSON.stringify(NET)}, 'bob', 'alice', ${JSON.stringify(reactionWire)})`), undefined);
  const msgLine = '[e2edm2]' + btoa(JSON.stringify(msgEnv));
  assert.equal(await phone2.run(`e2eReadOwnEcho(${JSON.stringify(NET)}, 'bob', {from: 'alice', text: ${JSON.stringify(msgLine)}}, true)`), 'hello');
});

// reactions.js on the phone: what it does with the echo of its own account's sealed reaction.
function page({ opened = null, mode = 'dm' } = {}) {
  const frames = [], toasts = [], queued = [];
  const element = () => ({ addEventListener() {}, querySelectorAll: () => [], querySelector: () => null, append() {}, style: {} });
  const buffer = [{ id: 11, from: 'bob', text: 'pizza tonight?', kind: 'privmsg', encrypted: true, reactionRef: 'a'.repeat(32) }];
  const context = vm.createContext({
    TextEncoder, TextDecoder, atob, btoa, console, crypto: webcrypto, performance, setTimeout: () => 0, clearTimeout() {},
    document: { ...element(), getElementById: () => null, body: element(), activeElement: null },
    localStorage: { getItem: () => null, setItem() {}, removeItem() {} },
    currentUser: 'alice', _wsAuthed: false, ws: {},
    networks: [{ config: { id: NET }, reactions: true }],
    _chanKeyFold: () => s => String(s || '').toLowerCase(),
    _dmTarget: t => t, _e2eRealTarget: t => t, getNick: () => 'alice',
    getBuf: () => buffer, isIgnored: () => false, _wsReady: () => true,
    showToast: text => toasts.push(text),
    wsend: frame => { frames.push(JSON.parse(JSON.stringify(frame))); return true; },
    e2eTargetState: () => ({ mode }), encryptionDeviceLocked: () => false,
    E2E_REACTION_DM_PREFIX: 'e2r1:', E2E_REACTION_PSK_PREFIX: 'e2r1p:',
    _e2eEnqueue: (cid, target, fn) => { queued.push(fn()); },
    e2eReadOwnReactionEcho: async () => opened,
    e2eDecryptIncoming: async () => ({ plaintext: opened, encrypted: true, pskCurrent: () => true }),
    _e2eCapturePskIngress: () => ({}), _e2eCapturePskAttempt: () => ({}),
  });
  context.window = context;
  context.addEventListener = () => {};
  context.matchMedia = () => ({ matches: false });
  context.E2E = { keyReady: true, _lockGen: 1, _serverLocked: false, identityKeys: null, trustStore: {}, dmSessions: {} };
  const run = code => vm.runInContext(code, context);
  run(REACTIONS);
  // This browser's saved reactions are not under test (IndexedDB).
  run('loadReactionHistory = () => null; journalReaction = async () => true;');
  const settle = async () => { for (let i = 0; i < 30; i++) await tick(); await Promise.all(queued); for (let i = 0; i < 10; i++) await tick(); };
  const shown = () => run(`(()=>{const s=chatReactions.get(reactionKey(${JSON.stringify(NET)},'bob','${'a'.repeat(32)}',true));
    return s?[...s.entries].map(([e,n])=>[e,[...n.keys()]]):[];})()`);
  return { run, frames, toasts, context, settle, shown };
}
const echo = (wire, extra = {}) => ({ conn_id: NET, target: 'bob', from: 'alice', prefix: 'alice!a@h',
  body: Buffer.from(wire).toString('base64url'), own: true, receipt: { request_id: crypto.randomUUID(), expires_at: 1000 }, ...extra });

test('the phone shows its own account\'s reaction made on the desktop, and a tap there takes it back', async () => {
  const p = page({ opened: plain(1) });
  await p.run(`receiveSealedReaction(${JSON.stringify(echo('e2r1:' + 'A'.repeat(60)))})`);
  await p.settle();
  assert.deepEqual(JSON.parse(JSON.stringify(p.shown())), [['👍', ['']]], 'shown as our own 👍');
  // The take-back from the desktop (a later receipt) removes it here too.
  p.context.__opened = plain(1, 1);
  p.run('e2eReadOwnReactionEcho = async () => __opened;');
  await p.run(`receiveSealedReaction(${JSON.stringify(echo('e2r1:' + 'B'.repeat(60), { receipt: { request_id: crypto.randomUUID(), expires_at: 2000 } }))})`);
  await p.settle();
  assert.deepEqual(JSON.parse(JSON.stringify(p.shown())), [], 'taken back');
  // An older confirmation arriving late does not bring it back.
  p.context.__opened = plain(1, 0);
  await p.run(`receiveSealedReaction(${JSON.stringify(echo('e2r1:' + 'C'.repeat(60), { receipt: { request_id: crypto.randomUUID(), expires_at: 1500 } }))})`);
  await p.settle();
  assert.deepEqual(JSON.parse(JSON.stringify(p.shown())), [], 'order kept');
});

test('a shared-key echo the server calls ours is shown as ours, as in 0.5.49; an echo that does not open shows nothing', async () => {
  // codex-rx28: our own reaction made on another browser of the account in a shared-key chat
  // shows here, as in 0.5.49 (one made on an older browser showed nowhere else). It is not proof
  // that it is ours — any holder of the key could seal one naming us — so it never goes into the
  // account's record, which the account's other browsers trust as ours (test-e2e-rx-away.mjs,
  // codex-rx2 #5).
  const psk = page({ opened: plain(0), mode: 'psk' });
  await psk.run(`receiveSealedReaction(${JSON.stringify(echo('e2r1p:' + 'A'.repeat(60)))})`);
  await psk.settle();
  assert.deepEqual(JSON.parse(JSON.stringify(psk.shown())), [['❤️', ['']]]);
  const none = page({ opened: undefined });
  await none.run(`receiveSealedReaction(${JSON.stringify(echo('e2r1:' + 'A'.repeat(60)))})`);
  await none.settle();
  assert.deepEqual(JSON.parse(JSON.stringify(none.shown())), []);
  // A Signal wire in a shared-key chat (or the other way round) is not opened at all.
  const mixed = page({ opened: plain(0), mode: 'psk' });
  await mixed.run(`receiveSealedReaction(${JSON.stringify(echo('e2r1:' + 'A'.repeat(60)))})`);
  await mixed.settle();
  assert.deepEqual(JSON.parse(JSON.stringify(mixed.shown())), []);
  // A reaction to a message this device does not have is not shown.
  const other = page({ opened: JSON.stringify({ v: 1, ref: 'b'.repeat(32), emoji: 1, remove: 0 }) });
  await other.run(`receiveSealedReaction(${JSON.stringify(echo('e2r1:' + 'A'.repeat(60)))})`);
  await other.settle();
  assert.equal(other.run('chatReactions.size'), 0);
});

test('the device that reacted still settles its own reaction from its pending entry (unchanged)', async () => {
  const p = page({ opened: null });
  const body = Buffer.from('e2r1:' + 'D'.repeat(60)).toString('base64url');
  p.run(`pendingChatReactions.set('r1', {connId: ${JSON.stringify(NET)}, target: 'bob', reference: '${'a'.repeat(32)}', emoji: '😂',
    remove: false, encrypted: true, generation: 1, body: ${JSON.stringify(body)}})`);
  await p.run(`receiveSealedReaction(${JSON.stringify({ ...echo('x'), body, receipt: undefined })})`);
  await p.settle();
  assert.deepEqual(JSON.parse(JSON.stringify(p.shown())), [['😂', ['']]]);
});
