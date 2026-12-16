// BUG5-B: private-chat encryption bugs found by the live test matrix (TEST-MATRIX.md §6).
//  P9  a contact renamed while this page was reloading (the rename is not proven to it):
//      their next encrypted message must open with the chat's keys and prove the rename
//      (also when this page never saw the NICK line); until then nothing goes to the new nick
//      in clear (held, one-click /encrypt on), and the typed message's key request waits for
//      their answer instead of falling back to plain text. A nick that sent us encrypted lines
//      that wait for the key exchange never gets clear text either.
//  P15 the reasons the server gives for discarding a key request (caller ID +g, registered-
//      only +R, 531) are said as such.
// Loads static/e2e.js twice into node vm contexts (alice's and bob's pages) with real
// WebCrypto ratchets; no servers, browser or network.
// Usage: node scripts/test-e2e-bug5-B.mjs [path/to/e2e.js]   (another copy shows what fails there)
import assert from 'node:assert/strict';
import { webcrypto } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import vm from 'node:vm';

const ENGINE = readFileSync(process.argv[2] || new URL('../static/e2e.js', import.meta.url), 'utf8');
const NET = '0f7e3c1a-1111-4222-8333-944455556666';
const key = nick => `@${NET}:${nick}`;
const K = JSON.stringify;
const b64 = bytes => Buffer.from(bytes).toString('base64');
const rand = n => webcrypto.getRandomValues(new Uint8Array(n));
const fastTimer = (fn, ms) => { const t = setTimeout(fn, Math.min(ms || 0, 20)); t.unref?.(); return t; };

function engine(me) {
  const store = new Map();
  const notices = [], frames = [];
  const localStorage = { getItem: k => store.has(k) ? store.get(k) : null, setItem: (k, v) => store.set(k, String(v)), removeItem: k => store.delete(k) };
  const context = vm.createContext({
    crypto: webcrypto, TextEncoder, TextDecoder, atob, btoa, localStorage, console, structuredClone, performance,
    currentUser: me, setTimeout: fastTimer, clearTimeout: t => clearTimeout(t), getNick: () => me,
    networks: [{ config: { id: NET }, connected: true }], buffers: {}, active: null,
    getBuf: (c, t) => (context.buffers[`${c}/${String(t).toLowerCase()}`] ||= []),
    wsend: frame => { frames.push(frame); return true; },
    sysMsg: (cid, target, text, kind, extras) => notices.push({ cid, target, text, extras }),
    _isServiceNick: () => false, _dmTarget: n => n, updateE2EIndicator: () => {}, showToast: () => {},
    isIgnored: () => false, _e2eRealTarget: n => n, getPmSettings: () => ({ enabled: false }), isPmAllowedFor: () => true,
  });
  context.window = context;
  const run = code => vm.runInContext(code, context);
  run(ENGINE);
  run(`E2E.keyReady = true; E2E.identityReady = true; E2E._bootPhase = 'ready'; E2E._krReceived = true; E2E._dmPolicyPending = null;
    E2E.state = { v: 1, seq: 1, idfp: 'own', trust: {}, ch: {}, dm: {} };`);
  context.__ev = { enabled: true, asked: true, explicit: [], plain: [] };
  run('e2eOnDmPolicy(__ev)');
  context.__frames = frames;
  // The server and the other devices: commits stay in memory, nothing is stored or fetched.
  run(`saveSession = async (nick, session) => { E2E.dmSessions[nick] = session; };
    _e2eWriteDeviceSession = async () => {};
    _e2eFetchSession = async () => null;
    _e2eRequestSession = async () => ({ blob: '', floor_blob: '' });
    _e2eRefreshAccountState = async () => true;
    _e2eWatchMissingOffer = () => {};
    _e2eWs = async msg => { __frames.push(msg); return true; };
    e2eSaveState = async () => true;
    _e2eReadyToSendInner = async () => true;   // (no own identity keys in this fixture)
    _e2ePlainContextCurrent = () => true;
    updateE2EIndicator = () => {};
    _wsReady = () => true;`);
  return { run, context, notices, frames };
}

async function identity() {
  const dh = await webcrypto.subtle.generateKey({ name: 'ECDH', namedCurve: 'P-256' }, true, ['deriveBits']);
  const sign = await webcrypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign', 'verify']);
  return { keys: { dhKeyPair: dh, signKeyPair: sign }, dh: b64(new Uint8Array(await webcrypto.subtle.exportKey('raw', dh.publicKey))),
    sign: b64(new Uint8Array(await webcrypto.subtle.exportKey('raw', sign.publicKey))) };
}
async function ratchetKeys() {
  const pair = await webcrypto.subtle.generateKey({ name: 'ECDH', namedCurve: 'P-256' }, true, ['deriveBits']);
  return { pub: b64(new Uint8Array(await webcrypto.subtle.exportKey('raw', pair.publicKey))),
    priv: JSON.stringify(await webcrypto.subtle.exportKey('jwk', pair.privateKey)) };
}

// alice and bob after a key exchange (as ratchetInitSend / ratchetInitRecv leave them): alice
// holds the chat as `bobNick`, bob as 'alice'; both pinned. Then a few messages both ways, so
// that bob's next message carries a NEW ratchet key (alice's DHr is his previous one).
async function pair(bobNick = 'nb') {
  const alice = engine('alice'), bob = engine(bobNick);
  const idA = await identity(), idB = await identity();
  alice.context.__id = idA.keys; alice.run('E2E.identityKeys = __id');
  bob.context.__id = idB.keys; bob.run('E2E.identityKeys = __id');
  const spkB = await ratchetKeys(), dhA = await ratchetKeys();
  const RK = b64(rand(32)), CK = b64(rand(32)), AD = b64(rand(64));
  const kb = key(bobNick), ka = key('alice');
  const fpB = await alice.run(`computeIdentityFingerprint(${K(idB.dh)}, ${K(idB.sign)})`);
  const fpA = await bob.run(`computeIdentityFingerprint(${K(idA.dh)}, ${K(idA.sign)})`);
  alice.context.__s = { nick: kb, connId: NET.toLowerCase(), RK, CKs: CK, CKr: null, Ns: 0, Nr: 0, PN: 0, DHs: dhA, DHr: spkB.pub,
    theirIdentityPub: idB.dh, theirSignPub: idB.sign, identityAD: AD, skipped: {}, isInitiator: true, offerVersion: 2 };
  alice.run(`E2E.dmSessions[${K(kb)}] = __s; E2E.trustStore[${K(kb)}] = { fingerprint: ${K(fpB)} };
    E2E.state.dm[${K(kb)}] = { on: 1, n: 1 }; E2E.state.trust[${K(kb)}] = { fp: ${K(fpB)} };`);
  bob.context.__s = { nick: ka, connId: NET.toLowerCase(), RK, CKs: null, CKr: CK, Ns: 0, Nr: 0, PN: 0, DHs: spkB, DHr: dhA.pub,
    theirIdentityPub: idA.dh, theirSignPub: idA.sign, identityAD: AD, skipped: {}, isInitiator: false };
  bob.run(`E2E.dmSessions[${K(ka)}] = __s; E2E.trustStore[${K(ka)}] = { fingerprint: ${K(fpA)} };
    E2E.state.dm[${K(ka)}] = { on: 1, n: 1 }; E2E.state.trust[${K(ka)}] = { fp: ${K(fpA)} };`);
  const wire = async (from, k, text) => {
    from.context.__t = text;
    return '[e2edm2]' + btoa(JSON.stringify(await from.run(`ratchetEncrypt(${K(k)}, __t)`)));
  };
  const deliver = async (to, sender, w, { live = true, prefix = null } = {}) => {
    to.context.__w = w;
    to.context.__o = { conn_id: NET, live, prefix: prefix || `${sender}!~u@host.example` };
    return { ...await to.run(`e2eDecryptIncoming(${K(sender)}, 'me', __w, __o)`) };
  };
  // alice → bob, bob → alice, alice → bob: bob has stepped his ratchet since alice last heard.
  assert.equal((await deliver(bob, 'alice', await wire(alice, kb, 'hello bob'))).plaintext, 'hello bob');
  assert.equal((await deliver(alice, bobNick, await wire(bob, ka, 'hello alice'))).plaintext, 'hello alice');
  assert.equal((await deliver(bob, 'alice', await wire(alice, kb, 'how are you'))).plaintext, 'how are you');
  // alice's page reloads: what it learned from live lines (who wrote from where) is gone.
  alice.run('_e2eAuthHosts.clear(); E2E._senderPfx.clear();');
  // FBL-1-6: bob's key answer as his CryptIRC sends it (the signed prekey signed by his identity).
  const bundleB = { identity_dh_key: idB.dh, identity_sign_key: idB.sign, signed_prekey: { key_id: 1, public_key: spkB.pub,
    signature: b64(new Uint8Array(await webcrypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, idB.keys.signKeyPair.privateKey, Buffer.from(spkB.pub, 'base64')))) } };
  return { alice, bob, kb, ka, wire, deliver, fpB, bundleB };
}

// ── P9: the renamed contact's encrypted message proves the rename ──────────────────────────
test('P9: after a reload, the renamed contact\'s next encrypted message opens with the chat\'s keys and links the new nick', async () => {
  const { alice, bob, kb, ka, wire, deliver } = await pair();
  // The IRC server announces the rename; this page has no user@host for the chat yet.
  alice.run(`e2eOnPeerNick(${K(NET)}, 'nb', 'nd', '~b@host.example')`);
  assert.equal(alice.run(`_e2eDmKey('nd', ${K(NET)})`), key('nd'), 'the NICK line alone links nothing');
  const w = await wire(bob, ka, 'proof from the renamed bob');
  const dh = JSON.parse(atob(w.slice(8))).h.d;
  assert.notEqual(alice.run(`E2E.dmSessions[${K(kb)}].DHr`), dh, 'the line carries a new ratchet key (the old twin match cannot see it)');
  const r = await deliver(alice, 'nd', w, { prefix: 'nd!~b@host.example' });
  assert.equal(r.plaintext, 'proof from the renamed bob', 'alice reads it');
  assert.equal(r.encrypted, true);
  assert.equal(alice.run(`_e2eDmKey('nd', ${K(NET)})`), kb, 'nd is now linked to the chat (proven)');
  assert.ok(alice.notices.some(n => /continues your encrypted chat with nb/.test(n.text)), 'alice is told');
  // The chat works both ways afterwards, with the same session.
  alice.context.__frames.length = 0;
  alice.context.__t = 'after the proof to bob';
  const out = await alice.run(`e2eEncryptOutgoing('nd', __t, ${K(NET)}, {})`);
  const sent = Array.isArray(out) ? out.join('\n') : JSON.stringify(out);
  assert.match(sent, /\[e2edm2\]/, 'alice → nd goes out encrypted');
  assert.ok(!sent.includes('after the proof'), 'never in clear');
});

test('P9: the rename happened while the page was reloading (no NICK line seen): the message still proves it', async () => {
  const { alice, bob, kb, ka, wire, deliver } = await pair();
  const r = await deliver(alice, 'nd', await wire(bob, ka, 'renamed while you reloaded'), { prefix: 'nd!~b@other-host.example' });
  assert.equal(r.plaintext, 'renamed while you reloaded');
  assert.equal(r.encrypted, true);
  assert.equal(alice.run(`_e2eDmKey('nd', ${K(NET)})`), kb);
});

test('P9: a line that does not open with any chat\'s keys is held as the nick\'s own and links nothing', async () => {
  const { alice, kb, deliver } = await pair();
  alice.run(`e2eOnPeerNick(${K(NET)}, 'nb', 'nd', '~b@host.example')`);
  const forged = '[e2edm2]' + btoa(JSON.stringify({ h: { d: alice.run(`E2E.dmSessions[${K(kb)}].DHr`), p: 0, n: 7 }, c: b64(rand(48)) }));
  const before = alice.run(`JSON.stringify(E2E.dmSessions[${K(kb)}])`);
  const r = await deliver(alice, 'nd', forged);
  assert.match(String(r.plaintext), /waiting for the key exchange|cannot decrypt/);
  assert.equal(alice.run(`_e2eDmKey('nd', ${K(NET)})`), key('nd'), 'not linked');
  assert.equal(alice.run(`JSON.stringify(E2E.dmSessions[${K(kb)}])`), before, 'the chat\'s ratchet is untouched');
});

// ── P9: nothing goes to the unproven nick in clear ─────────────────────────────────────────
test('P9: before the proof, nothing goes to the renamed contact in clear (held, How to fix with /encrypt on)', async () => {
  const { alice } = await pair();
  alice.run(`e2eOnPeerNick(${K(NET)}, 'nb', 'nd', '~b@host.example')`);
  assert.equal(alice.run(`e2eExplicitPending('nd', ${K(NET)})`), true, 'app.js treats it like a chat encrypted on purpose (no plain fallback)');
  assert.equal(alice.run(`_e2eDmGated(${K(key('nd'))})`), false);
  alice.context.__t = 'to the renamed contact before proof';
  // A file link, /notice, … (not a typed message): never plain.
  const out = await alice.run(`e2eEncryptOutgoing('nd', __t, ${K(NET)}, {})`);
  assert.notEqual(out, null, 'not released as plain text');
  assert.ok(out?.e2eBlocked || out === alice.run('E2E_ENCRYPT_BLOCKED'), 'blocked');
  assert.match(alice.run('E2E.lastBlockReason'), /nd was nb a moment ago.*not sent.*\/encrypt on nd/);
  assert.ok(alice.notices.some(n => n.extras?.e2eFixCode === 'renamed'), 'a How to fix line (one-click /encrypt on)');
  const guide = alice.run(`_e2eFixGuide('renamed', ${K(NET)}, 'nd')`);
  assert.equal(guide.you[0].cmd, '/encrypt on nd');
  assert.equal(guide.you[0].run, true);
  // The plain auto-release of a held draft never picks it.
  alice.run(`E2E._bootPhase = 'ready'`);
  assert.equal(alice.run(`e2ePlainOnceSettled('nd', ${K(NET)})`), false);
  // /encrypt off nd (the user's own choice) releases it.
  alice.run(`E2E.state.dm[${K(key('nd'))}] = { on: 0, n: 2 }`);
  assert.equal(alice.run(`e2eExplicitPending('nd', ${K(NET)})`), false);
});

test('P9: the typed message\'s key request to the renamed contact waits for their CryptIRC (CTCP), and their identity continues the chat', async () => {
  const { alice, kb, fpB, bundleB } = await pair();
  alice.run(`e2eOnPeerNick(${K(NET)}, 'nb', 'nd', '~b@host.example')`);
  alice.context.__approval = {};
  const started = alice.run(`_e2eAutoStart('nd', ${K(key('nd'))}, ${K(NET)}, __approval)`);
  const asked = () => alice.frames.find(f => f.type === 'e2e_fetch_bundle' && f.wait_for_peer === true);
  for (let i = 0; i < 200 && !asked(); i++) await new Promise(r => setImmediate(r));
  const frame = asked();
  assert.ok(frame, 'a key request that asks their CryptIRC (not the server-only first-contact check → plain)');
  // Their CryptIRC answers with nb's identity: the chat continues under nd.
  // (FBL-1-6: with a real key answer. A made-up bundle around nb's public identity keys, which
  // this test used to send, no longer counts: scripts/test-e2e-fbl-B.mjs.)
  alice.context.__ev = { type: 'e2e_bundle', conn_id: NET, req: frame.req, username: 'nd', bridge: true, bundle: bundleB };
  await alice.run('e2eHandleEvent(__ev)');
  assert.equal(await started, 'ready');
  assert.equal(alice.run(`_e2eDmKey('nd', ${K(NET)})`), kb);
  assert.equal(alice.run(`E2E.trustStore[${K(kb)}].fingerprint`), fpB);
});

test('P9: someone whose encrypted lines wait for the key exchange never gets clear text back', async () => {
  const { alice } = await pair();
  const stranger = '[e2edm2]' + btoa(JSON.stringify({ h: { d: b64(rand(65)), p: 0, n: 0 }, c: b64(rand(48)) }));
  alice.context.__w = stranger;
  alice.context.__o = { conn_id: NET, live: true, prefix: 'carol!~c@c.example' };
  await alice.run(`e2eDecryptIncoming('carol', 'me', __w, __o)`);
  assert.equal(alice.run(`e2eExplicitPending('carol', ${K(NET)})`), true);
  alice.context.__t = 'hi carol';
  const out = await alice.run(`e2eEncryptOutgoing('carol', __t, ${K(NET)}, {})`);
  assert.notEqual(out, null, 'not plain');
  assert.match(alice.run('E2E.lastBlockReason'), /carol sent you encrypted messages.*not sent unencrypted/);
});

// ── P15: the server's reason for a discarded key request ───────────────────────────────────
test('P15: a key request discarded by caller ID (+g) / registered-only (+R) / 531 is told as such', async () => {
  const { run, context, notices } = engine('alice');
  // The server reports the numeric as the request's answer: said at once, and /encrypt on can
  // be retried right after bob allowed alice (no "wait before restarting").
  const rk = JSON.stringify(['alice', key('bob')]);
  run(`_e2eRestartRequested.set(${K(rk)}, Date.now()); E2E._pendingOn = { ${K(key('bob'))}: { t: Date.now(), target: 'bob', nick: 'bob', cid: ${K(NET)}, req: 'r1', restart: true } };`);
  context.__ev = { type: 'e2e_bundle_missing', conn_id: NET, req: 'r1', reason: 'peer-callerid' };
  await run('e2eHandleEvent(__ev)');
  assert.ok(notices.some(n => /bob only accepts private messages from people they have allowed \(caller ID, user mode \+g\)/.test(n.text)), 'the specific line');
  assert.equal(run(`_e2eRestartRequested.has(${K(rk)})`), false, 'a refused request is no restart storm');
  assert.equal(run(`!!E2E._pendingOn[${K(key('bob'))}]`), false);
  // P16: bob's CryptIRC answered "setup" (he was asked to turn it on): when he presses Turn
  // on, the automatic retry is not refused with "wait a few seconds before restarting".
  run(`_e2eRestartRequested.set(${K(rk)}, Date.now()); E2E._pendingOn = { ${K(key('bob'))}: { t: Date.now(), target: 'bob', nick: 'bob', cid: ${K(NET)}, req: 'r2', restart: true, reopen: true } };`);
  context.__ev = { type: 'e2e_bundle_missing', conn_id: NET, req: 'r2', reason: 'peer-setup' };
  await run('e2eHandleEvent(__ev)');
  assert.equal(run(`_e2eRestartRequested.has(${K(rk)})`), false, 'no keys were handed out: no restart throttle');
  assert.match(run(`_e2eBundleFailure('bob', 'peer-callerid')`), /only accepts private messages from people they have allowed \(caller ID, user mode \+g\).*Nothing was sent unencrypted/);
  assert.match(run(`_e2eBundleFailure('bob', 'peer-regonly')`), /registered nick \(user mode \+R\).*Nothing was sent unencrypted/);
  assert.match(run(`_e2eBundleFailure('bob', 'peer-refused')`), /refused private messages to bob/);
});

// ── P16: a message typed while the answered keys are being saved ───────────────────────────
test('P16: while their keys are being saved, a typed message waits and is sent encrypted by itself; only an open identity question needs the user', () => {
  const { run } = engine('alice');
  const k = key('bob');
  run(`E2E._pendingOn = { ${K(k)}: { t: Date.now(), answered: Date.now(), target: 'bob', nick: 'bob', cid: ${K(NET)}, req: 'r1' } };`);
  const st = run(`e2eTargetState('bob', { conn_id: ${K(NET)} })`);
  assert.equal(st.mode, 'blocked', 'never plain meanwhile');
  assert.equal(st.signalCheck, true, 'the composer holds it and sends it when the session is ready (R3-C signal-check)');
  assert.doesNotMatch(st.reason, /confirm .* identity/, 'no identity question is open: not "confirm their identity first"');
  run(`E2E._idAsk[${K(k)}] = { key: ${K(k)} }`);
  const asking = run(`e2eTargetState('bob', { conn_id: ${K(NET)} })`);
  assert.equal(asking.signalCheck, undefined);
  assert.match(asking.reason, /confirm bob's identity first/);
});

test('P16: /encrypt off tells the server the chat is off (its re-enable asks this user instead of getting keys)', () => {
  // The server side (DmPolicy.off, e2e_bridge decide → "setup" + the Turn on prompt) is
  // covered by the Rust test a_chat_turned_off_is_not_offered_keys_until_turned_on_again.
  // (One change with the removal of the "on purpose" mark, saved together: fourth audit.)
  // (Its behaviour, also in a channel window, is tested in test-e2e-auto-encrypt.mjs.)
  assert.match(ENGINE, /if \(!isChannel && E2E\.keyReady\) change\.off_add = \[explicitOff\];[\s\S]{0,800}?e2eSetDmPolicy\(change\);/);
});
