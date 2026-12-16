// FBL group B: nick links and the decision to send in clear (Fable E2E audit of v0.5.49).
// Each test replays an audit attack or failure against static/e2e.js loaded into node vm
// contexts (alice's and bob's pages, real WebCrypto ratchets); the "server" is a function
// that answers the page's frames, so it can lie. No servers, browser or network.
//   FBL-9-9  a server alone makes a nick link (NICK), ends it (QUIT), marks the nick plain and
//            names the ciphertext it received: the stored plaintext must not be re-sent
//   FBL-9-1  the same with a link made by a genuine message (decided by the chat that
//            encrypted the row, never re-sent in clear by itself)
//   FBL-2-1 = FBL-9-2  a link that ends (quit, renamed, taken, expired, made void) leaves the
//            nick held, not an unencrypted first contact
//   FBL-1-6 = FBL-2-3  public identity keys in a key answer do not link a nick
//   FBL-2-2  another identity's offer under a linked nick is refused, not a first contact
//   FBL-9-3  /encrypt off then /encrypt on: held by the account's own sealed settings
//   FBL-9-4  a queued plain line is re-checked for "encrypted on purpose, not set up" / holds
//   FBL-9-5  recipient lists and nick@host forms get the same holds
//   FBL-9-6  /encrypt peer-off ends on a held or replayed message that is newer
//   FBL-9-7  /encrypt off keeps the rest of the device hint record
//   FBL-9-8  a "keeps encryption off" mark recorded by a lookup is said in the chat
// Usage: node scripts/test-e2e-fbl-B.mjs [path/to/e2e.js [path/to/app.js]]
//   (pass the files of another revision to see what fails there)
import assert from 'node:assert/strict';
import { webcrypto } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import vm from 'node:vm';

const ENGINE = readFileSync(process.argv[2] || new URL('../static/e2e.js', import.meta.url), 'utf8');
const APP = readFileSync(process.argv[3] || new URL('../static/app.js', import.meta.url), 'utf8');
const NET = '0f7e3c1a-1111-4222-8333-944455556666';
const key = nick => `@${NET}:${nick}`;
const K = JSON.stringify;
const b64 = bytes => Buffer.from(bytes).toString('base64');
const rand = n => webcrypto.getRandomValues(new Uint8Array(n));
const fastTimer = (fn, ms) => { const t = setTimeout(fn, Math.min(ms || 0, 20)); t.unref?.(); return t; };
const tick = () => new Promise(r => setImmediate(r));

function engine(me) {
  const store = new Map();
  const notices = [], frames = [], resends = [];
  const localStorage = { getItem: k => store.has(k) ? store.get(k) : null, setItem: (k, v) => store.set(k, String(v)), removeItem: k => store.delete(k) };
  const context = vm.createContext({
    crypto: webcrypto, TextEncoder, TextDecoder, atob, btoa, localStorage, console, structuredClone, performance,
    currentUser: me, setTimeout: fastTimer, clearTimeout: t => clearTimeout(t), getNick: () => me,
    networks: [{ config: { id: NET }, connected: true }], buffers: {}, active: null,
    getBuf: (c, t) => (context.buffers[`${c}/${String(t).toLowerCase()}`] ||= []),
    sysMsg: (cid, target, text, kind, extras) => notices.push({ cid, target, text, extras }),
    _isServiceNick: () => false, _dmTarget: n => n, updateE2EIndicator: () => {}, showToast: () => {},
    isIgnored: () => false, _e2eRealTarget: n => n, getPmSettings: () => ({ enabled: false }), isPmAllowedFor: () => true,
    // app.js: what the old code used to send an "undelivered" encrypted row again, in clear.
    _e2eSendToTargets: async (cid, verb, to, text) => { resends.push([verb, to, text]); return true; },
    _setMsgSendState: (row, state) => { if (state) row.sendState = state; else delete row.sendState; },
    _unsentPlainDrafts: new Map(), _sentMsgs: [],
  });
  context.window = context;
  // The server: sees every frame the page sends and may answer with events (set per test).
  let server = null;
  const out = frame => { frames.push(frame); if (server) setImmediate(() => { try { server(frame); } catch (e) { console.error(e); } }); return true; };
  context.wsend = out;
  const run = code => vm.runInContext(code, context);
  run(ENGINE);
  run(`E2E.keyReady = true; E2E.identityReady = true; E2E._bootPhase = 'ready'; E2E._krReceived = true; E2E._dmPolicyPending = null;
    E2E.state = { v: 1, seq: 1, idfp: 'own', trust: {}, ch: {}, dm: {} };`);
  context.__frames = frames;
  context.__out = out;
  // The other devices and the stored copies: commits stay in memory, nothing is fetched.
  run(`saveSession = async (nick, session) => { E2E.dmSessions[nick] = session; };
    _e2eWriteDeviceSession = async () => {};
    _e2eFetchSession = async () => null;
    _e2eRequestSession = async () => ({ blob: '', floor_blob: '' });
    _e2eRefreshAccountState = async () => true;
    _e2eWatchMissingOffer = () => {};
    _e2eWs = async msg => { __out(msg); return true; };
    // (A save that reports success, as the real one does once stored: /encrypt peer-off waits for it.)
    e2eSaveState = () => { const p = Promise.resolve(true); E2E._stateSaving = p; p.then(() => { if (E2E._stateSaving === p) E2E._stateSaving = null; }); return p; };
    _e2eReadyToSendInner = async () => true;   // (no own identity keys needed for this)
    _e2ePlainContextCurrent = () => true;
    updateE2EIndicator = () => {};
    _wsReady = () => true;`);
  const event = async ev => { context.__ev = ev; return run('e2eHandleEvent(__ev)'); };
  const policy = p => { context.__p = { enabled: true, asked: true, explicit: [], plain: [], ...p }; run('e2eOnDmPolicy(__p)'); run('E2E._dmPolicyPending = null'); };
  policy({});
  const e = { run, context, notices, frames, resends, event, policy, setServer: fn => { server = fn; } };
  // A server that answers key lookups the way an honest one does for a nick that is not one
  // of its accounts: nothing for a lookup that did not ask the nick ("unsupported"), no
  // answer from the nick otherwise. `answers[nick]` replaces that (an event, or a function).
  e.answers = {};
  server = frame => {
    if (frame.type !== 'e2e_fetch_bundle') return;
    const custom = e.answers[String(frame.username).toLowerCase()];
    if (typeof custom === 'function') return void custom(frame);
    void event(custom ? { ...custom, conn_id: frame.conn_id, req: frame.req, username: frame.username }
      : { type: 'e2e_bundle_missing', conn_id: frame.conn_id, req: frame.req, reason: frame.wait_for_peer ? 'unconfirmed' : 'unsupported' });
  };
  // What app.js does with a typed message: encrypt (or not), queue the line, show its row.
  e.type = async (nick, text) => {
    context.__t = text; context.__a = {};
    const out = await run(`e2eEncryptOutgoing(${K(nick)}, __t, ${K(NET)}, { auto: true, approval: __a })`);
    if (out === null) { frames.push({ type: 'send', conn_id: NET, raw: `PRIVMSG ${nick} :${text}` }); return { plain: true }; }
    if (typeof out !== 'string') return { blocked: true, reason: run('E2E.lastBlockReason') };
    const row = { ts: Date.now() / 1000 | 0, from: me, text, kind: 'privmsg', encrypted: true, _dmHistoryWire: out, _dmHistoryState: 'ready' };
    context.getBuf(NET, nick).push(row);
    context._sentMsgs.push({ t: Date.now(), conn: NET, target: nick, text: out, row });
    frames.push({ type: 'send', conn_id: NET, raw: `PRIVMSG ${nick} :${out}` });
    return { wire: out, row };
  };
  e.clearLines = () => frames.filter(f => f.type === 'send' && /^(PRIVMSG|NOTICE) \S+ :(?!\[e2e(dm2|x3dh)\])/.test(f.raw || '')).map(f => f.raw);
  e.linked = nick => run(`_e2eDmKey(${K(nick)}, ${K(NET)})`);
  return e;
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
const signB64 = async (id, bytes) => b64(new Uint8Array(await webcrypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, id.keys.signKeyPair.privateKey, bytes)));

// alice and bob after a key exchange, both pinned, with a few messages both ways; alice's
// page has seen bob write from `nb!~b@host.example` in an authenticated message.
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
  const deliver = async (to, sender, w, { live = true, prefix = null, ...more } = {}) => {
    to.context.__w = w;
    to.context.__o = { conn_id: NET, live, prefix: prefix || `${sender}!~b@host.example`, ...more };
    return { ...await to.run(`e2eDecryptIncoming(${K(sender)}, 'me', __w, __o)`) };
  };
  assert.equal((await deliver(bob, 'alice', await wire(alice, kb, 'hello bob'))).plaintext, 'hello bob');
  assert.equal((await deliver(alice, bobNick, await wire(bob, ka, 'hello alice'))).plaintext, 'hello alice');
  assert.equal((await deliver(bob, 'alice', await wire(alice, kb, 'how are you'))).plaintext, 'how are you');
  alice.notices.length = 0; alice.frames.length = 0;
  // bob's real key answer (his signed prekey, signed by his identity): public, anyone can copy it.
  const bundleB = { identity_dh_key: idB.dh, identity_sign_key: idB.sign,
    signed_prekey: { key_id: 1, public_key: spkB.pub, signature: await signB64(idB, Buffer.from(spkB.pub, 'base64')) } };
  return { alice, bob, kb, ka, wire, deliver, fpB, idB, bundleB };
}
// A signed, dated offer (key exchange) from identity `id`.
async function offerFrom(e, id) {
  const eph = await ratchetKeys();
  const hdr = { sender_ik: id.dh, sender_sign_ik: id.sign, ephemeral_pub: eph.pub, spk_id: 1, used_otpk_id: null };
  e.context.__h = hdr;
  hdr.sender_sign_sig = await signB64(id, await e.run('_x3dhHeaderSigData(__h)'));
  hdr.ts = Math.floor(Date.now() / 1000);
  hdr.ts_sig = await signB64(id, await e.run('_e2eOfferTimeSigData(__h)'));
  return hdr;
}
const peerPlain = (e, nick, wire) => { e.context.__pp = { conn_id: NET, nick, unsent_wire: wire, explicit: false, session: false };
  return e.run(`_e2eHandlePeerPlain(__pp, ${K(NET)}, ${K(nick)})`); };
const rec = (e, nick) => { const r = e.run(`JSON.stringify(_e2eAliasMap()[${K(key(nick))}] || null)`); return JSON.parse(r); };

// ═══ FBL-9-9 (critical): the server alone ════════════════════════════════════════════════
test('FBL-9-9: a server that fabricates NICK, QUIT, the plain mark and e2e_peer_plain does not get an encrypted message re-sent in clear', async () => {
  const { alice } = await pair();
  // 1. The server announces "nb is now nb_" with the user@host it relayed for nb itself.
  alice.run(`e2eOnPeerNick(${K(NET)}, 'nb', 'nb_', '~b@host.example')`);
  // 2. The user keeps chatting in that window. The line is encrypted with nb's keys; the
  //    server receives the ciphertext and keeps it.
  const sent = await alice.type('nb_', 'the account number is 4471');
  assert.ok(sent.wire, 'the typed message is encrypted (an honest rename keeps working without a prompt)');
  assert.ok(!sent.wire.includes('4471'));
  // 3. The server says nb_ quit, lists nb_ as "keeps encryption off", and names the ciphertext.
  alice.run(`e2eOnPeerQuit(${K(NET)}, 'nb_')`);
  alice.policy({ plain: [key('nb_')] });
  await peerPlain(alice, 'nb_', sent.wire);
  await tick();
  assert.deepEqual(alice.resends, [], 'the plaintext of the encrypted row is not handed back for a plain send');
  assert.deepEqual(alice.clearLines(), [], 'nothing left in clear');
  assert.equal(sent.row.sendState, 'failed', 'the row is marked not sent');
  assert.ok(alice.context.getBuf(NET, 'nb_').includes(sent.row), 'and stays, with its text');
  assert.equal(alice.context._unsentPlainDrafts.get(sent.row)?.signal, true, 'its draft can be restored only as an encrypted one');
  assert.ok(alice.notices.some(n => n.extras?.e2eFixCode), 'the user is asked in that chat (How to fix), nothing is decided for them');
  // 4. And the next message typed there does not go out in clear either.
  const next = await alice.type('nb_', 'and the code is 9002');
  assert.ok(!next.plain, 'not sent as ordinary IRC');
  assert.deepEqual(alice.clearLines(), []);
  // The same events again (the server can repeat them for every recorded line).
  await peerPlain(alice, 'nb_', sent.wire);
  assert.deepEqual(alice.resends, []);
});

// ═══ FBL-9-1 (high): decided by the chat that encrypted the row ══════════════════════════
test('FBL-9-1: e2e_peer_plain for a row that went through a nick link is judged by the linked chat, also after a forged QUIT', async () => {
  const { alice, bob, kb, ka, wire, deliver } = await pair();
  // A genuine message of bob's delivered under a fresh nick links it (the audit's variant:
  // the server relabels one of bob's lines).
  assert.equal((await deliver(alice, 'nd', await wire(bob, ka, 'it is me under another nick'), { prefix: 'nd!~b@host.example' })).plaintext, 'it is me under another nick');
  assert.equal(alice.linked('nd'), kb);
  const sent = await alice.type('nd', 'reply with a secret');
  assert.ok(sent.wire);
  alice.run(`e2eOnPeerQuit(${K(NET)}, 'nd')`);
  alice.policy({ plain: [key('nd')] });
  alice.notices.length = 0;
  await peerPlain(alice, 'nd', sent.wire);
  await tick();
  assert.deepEqual(alice.resends, [], 'the reply is not sent again in clear');
  assert.equal(sent.row.sendState, 'failed');
  assert.ok(alice.notices.some(n => n.extras?.e2eFixCode), 'asked, not resent');
  assert.equal(alice.run(`_e2eSentChats.get(${K(sent.wire)})`), kb, 'the chat that encrypted the line is recorded with it');
  // With the account's automatic encryption off instead of a plain mark (the other way the
  // nick's own key became "not encrypted").
  const again = await alice.type('nd', 'x');   // (held now)
  assert.ok(!again.plain);
  alice.policy({ enabled: false });
  await peerPlain(alice, 'nd', sent.wire);
  assert.deepEqual(alice.resends, []);
});

test('FBL-9-1: a row whose chat has no encryption of its own is not re-sent in clear by itself either (the user sends it again)', async () => {
  const alice = engine('alice');
  // An encrypted row to a nick with no pin, session or setting here (a race: the session
  // was dropped between the send and the event). The server marks the nick plain.
  const row = { ts: Date.now() / 1000 | 0, from: 'alice', text: 'was encrypted', kind: 'privmsg', encrypted: true, _dmHistoryWire: '[e2edm2]WIRE0', _dmHistoryState: 'ready' };
  alice.context.getBuf(NET, 'pairnew').push(row);
  alice.context._sentMsgs.push({ t: Date.now(), conn: NET, target: 'pairnew', text: '[e2edm2]WIRE0', row });
  alice.policy({ plain: [key('pairnew')] });
  await peerPlain(alice, 'pairnew', '[e2edm2]WIRE0');
  await tick();
  assert.deepEqual(alice.resends, [], 'no automatic plain copy');
  assert.equal(row.sendState, 'failed');
  assert.ok(alice.notices.some(n => /pairnew keeps encryption off, so your messages to pairnew are sent normally/.test(n.text)), 'the plain chat is still explained');
  assert.ok(alice.notices.some(n => /was encrypted, so it was not sent.*Restore draft.*\/encrypt off pairnew/.test(n.text)), 'and how to send that message without encryption');
});

// ═══ FBL-2-1 = FBL-9-2 (high): a link that ends ══════════════════════════════════════════
async function linked() {
  const p = await pair();
  // nb writes as nd: proven link.
  await p.deliver(p.alice, 'nd', await p.wire(p.bob, p.ka, 'renamed'), { prefix: 'nd!~b@host.example' });
  assert.equal(p.alice.linked('nd'), p.kb);
  p.alice.notices.length = 0; p.alice.frames.length = 0;
  return p;
}
const held = async (alice, nick, why) => {
  const out = await alice.type(nick, `typed after: ${why}`);
  assert.ok(!out.plain, `${why}: the typed message is not sent in clear`);
  assert.deepEqual(alice.clearLines(), [], `${why}: nothing in clear`);
  assert.equal(alice.linked(nick), key(nick), `${why}: the link no longer resolves`);
  assert.equal(alice.run(`_e2eHoldFor(${K(key(nick))})?.why`), 'unlinked', `${why}: the nick is held`);
  assert.equal(alice.run(`_e2eDmGated(${K(key(nick))})`), false, `${why}: never "not encrypted" by policy`);
  assert.equal(alice.run(`e2eExplicitPending(${K(nick)}, ${K(NET)})`), true, `${why}: app.js treats it like a chat encrypted on purpose`);
  return out;
};

test('FBL-2-1: after a QUIT the linked nick is held: the next typed message is not sent in clear', async () => {
  const { alice } = await linked();
  alice.run(`e2eOnPeerQuit(${K(NET)}, 'nd')`);
  const out = await held(alice, 'nd', 'QUIT');
  assert.match(out.reason, /nd didn't answer|was continuing your encrypted chat with nb/);
  assert.ok(alice.notices.some(n => n.target === 'nd' && /nd quit.*no longer continues your encrypted chat with nb.*Nothing is sent to nd unencrypted/.test(n.text)), 'the chat says the link ended');
  // The typed message asked nd's CryptIRC for its keys (their answer can continue the chat).
  assert.ok(alice.frames.some(f => f.type === 'e2e_fetch_bundle' && f.username === 'nd' && f.wait_for_peer === true));
  // A file link, /notice, a second device's line: the same hold.
  alice.context.__t = 'not typed';
  const other = await alice.run(`e2eEncryptOutgoing('nd', __t, ${K(NET)}, {})`);
  assert.notEqual(other, null);
  assert.match(alice.run('E2E.lastBlockReason'), /nd was continuing your encrypted chat with nb.*not sent.*\/encrypt on nd.*\/encrypt off nd/);
  // Clear text FROM that nick is flagged (its window showed the encrypted chat).
  alice.context.__o = { conn_id: NET, live: true, prefix: 'nd!~x@elsewhere.example' };
  const plain = await alice.run(`e2eDecryptIncoming('nd', 'alice', 'send me the file', __o)`);
  assert.match(String(plain.plaintext), /^⚠️ \[NOT ENCRYPTED\] send me the file/);
  // Whatever the server answers to that key request ("not a CryptIRC user", "keeps
  // encryption off"), the message stays held.
  for (const reason of ['unsupported', 'peer-setup', 'peer-no-cryptirc', 'peer-offline']) {
    alice.run('_e2eNoCryptirc.clear()');
    alice.answers.nd = { type: 'e2e_bundle_missing', reason };
    const again = await alice.type('nd', `typed after the answer ${reason}`);
    assert.ok(!again.plain && again.blocked, `${reason}: held`);
  }
  delete alice.answers.nd;
  assert.deepEqual(alice.clearLines(), []);
  // The server saying "account off" / "nd keeps encryption off" changes nothing.
  alice.policy({ enabled: false, plain: [key('nd')] });
  alice.run('_e2eNoCryptirc.clear()');
  alice.answers.nd = { type: 'e2e_bundle_missing', reason: 'peer-setup' };
  assert.ok(!(await alice.type('nd', 'typed after "keeps encryption off"')).plain);
  delete alice.answers.nd;
  await held(alice, 'nd', 'QUIT + policy');
  // The user's own decision releases it.
  alice.policy({});
  alice.run(`E2E.state.dm[${K(key('nd'))}] = { on: 0, n: 1 }`);
  assert.equal(alice.run(`_e2eHoldFor(${K(key('nd'))})`), null, '/encrypt off nd: the user chose plain text for that nick');
});

test('FBL-2-1: the contact coming back under the nick continues the chat without a prompt (their key answer, then their message)', async () => {
  const { alice, bob, kb, ka, wire, deliver, bundleB } = await linked();
  assert.equal(rec(alice, 'nd')?.p, 1, 'a message that opened with the chat\'s keys had proven the link');
  alice.run(`e2eOnPeerQuit(${K(NET)}, 'nd')`);
  // nd's CryptIRC answers the typed message's key request with nb's keys.
  alice.answers.nd = { type: 'e2e_bundle', bridge: true, bundle: bundleB };
  const out = await alice.type('nd', 'are you back?');
  assert.ok(out.wire, 'sent encrypted, no question asked');
  assert.equal(alice.linked('nd'), kb);
  assert.equal(rec(alice, 'nd').p, undefined, 'followed, not proven (a key answer is public data)');
  assert.equal((await deliver(bob, 'alice', out.wire)).plaintext, 'are you back?', 'bob reads it');
  // His next message proves it again.
  await deliver(alice, 'nd', await wire(bob, ka, 'yes'), { prefix: 'nd!~b@host.example' });
  assert.equal(rec(alice, 'nd').p, 1);
  // And a held nick whose holder simply writes encrypted with the chat's keys is linked again.
  alice.run(`e2eOnPeerQuit(${K(NET)}, 'nd')`);
  assert.equal(alice.linked('nd'), key('nd'));
  assert.equal((await deliver(alice, 'nd', await wire(bob, ka, 'again'), { prefix: 'nd!~b@other.example' })).plaintext, 'again');
  assert.equal(alice.linked('nd'), kb);
  assert.equal(rec(alice, 'nd').p, 1);
});

test('FBL-2-1: renamed back, renamed away, taken by someone else, or older than 7 days: held each time', async () => {
  let { alice } = await linked();
  alice.run(`e2eOnPeerNick(${K(NET)}, 'nd', 'nb', '~b@host.example')`);   // back to the chat's own nick
  await held(alice, 'nd', 'renamed back');
  ({ alice } = await linked());
  alice.run(`e2eOnPeerNick(${K(NET)}, 'nd', 'ne', '~x@unknown.example')`);   // on to another nick
  await held(alice, 'nd', 'renamed away');
  assert.ok(!(await alice.type('ne', 'to the new nick')).plain, 'the new nick is held too (not proven)');
  ({ alice } = await linked());
  alice.run(`e2eOnPeerNick(${K(NET)}, 'carol', 'nd', '~c@c.example')`);   // someone else takes it
  await held(alice, 'nd', 'taken');
  ({ alice } = await linked());
  alice.run(`{ const m = _e2eAliasMap(); m[${K(key('nd'))}].t = Date.now() - 8 * 24 * 3600 * 1000; }`);
  await held(alice, 'nd', 'expired');
});

test('FBL-2-1: a held nick stays held when it is renamed again, and across a flood of renames', async () => {
  const { alice } = await linked();
  alice.run(`e2eOnPeerQuit(${K(NET)}, 'nd')`);
  alice.run(`e2eOnPeerNick(${K(NET)}, 'nd', 'nd2', '~x@unknown.example')`);
  assert.equal(alice.run(`_e2eHoldFor(${K(key('nd2'))})?.from`), key('nb'), 'whoever held nd is still not proven under nd2');
  // The server announces hundreds of renames of the contact: the held record survives, and
  // no nick that was held or followed is forgotten to make room.
  alice.run('_e2eAuthHosts.clear()');
  alice.run(`e2eOnPeerNick(${K(NET)}, 'nb', 'realnew', '~b@host.example')`);   // a real, unproven rename: held
  for (let i = 0; i < 400; i++) alice.run(`e2eOnPeerNick(${K(NET)}, 'nb', 'flood${i}', '~b@host.example')`);
  await held(alice, 'nd', 'rename flood');
  assert.ok(alice.run('Object.keys(_e2eAliasMap()).length') <= 200);
  assert.ok(!(await alice.type('realnew', 'to the renamed contact')).plain, 'the earlier rename hold was not pushed out');
  assert.equal(alice.run(`_e2eHoldFor(${K(key('realnew'))})?.why`), 'renamed');
  // More renames of one contact than are kept: every unknown nick on that network is held
  // for a day (CryptIRC can't tell which one is the contact), and the user is told why.
  assert.ok(!(await alice.type('flood399', 'to the last one')).plain);
  const zed = await alice.type('zed', 'to someone new meanwhile');
  assert.ok(zed.blocked && /so many nick changes for nb/.test(zed.reason), zed.reason);
  assert.ok(!alice.frames.some(f => f.type === 'e2e_fetch_bundle' && f.username === 'zed' && f.wait_for_peer), 'no key request to every nick');
  alice.run(`E2E.state.dm[${K(key('zed'))}] = { on: 0, n: 1 }; e2eCheckOptOutSlot = async () => 'empty';`);   // /encrypt off zed (its saved slot is empty)
  assert.ok((await alice.type('zed', 'plain by choice')).plain, 'the user\'s own /encrypt off releases a nick');
});

test('FBL-2-1: a rename hold is not released by another NICK or QUIT line from the server', async () => {
  const { alice } = await pair();
  alice.run('_e2eAuthHosts.clear()');   // (as after a reload: renames are not proven)
  alice.run(`e2eOnPeerNick(${K(NET)}, 'nb', 'nd', '~b@host.example')`);
  assert.equal(alice.run(`_e2eHoldFor(${K(key('nd'))})?.why`), 'renamed');
  alice.run(`e2eOnPeerNick(${K(NET)}, 'nd', 'elsewhere', '~b@host.example')`);   // "nd is now elsewhere"
  alice.run(`e2eOnPeerNick(${K(NET)}, 'zed', 'nd', '~z@z.example')`);            // "zed is now nd"
  alice.run(`e2eOnPeerQuit(${K(NET)}, 'nd')`);
  const out = await alice.type('nd', 'after the server moved the nick around');
  assert.ok(!out.plain, 'still not sent in clear');
  assert.equal(alice.run(`_e2eHoldFor(${K(key('nd'))})?.why`), 'renamed');
  assert.equal(alice.run(`_e2eHoldFor(${K(key('elsewhere'))})?.why`), 'renamed', 'and the nick it moved to is held too');
});

test('FBL-2-1: a held nick is not released by a NICK line that only changes letter case', async () => {
  const { alice } = await linked();
  alice.run(`e2eOnPeerQuit(${K(NET)}, 'nd')`);
  alice.run(`e2eOnPeerNick(${K(NET)}, 'ND', 'nd', '~x@elsewhere.example')`);
  alice.run(`e2eOnPeerNick(${K(NET)}, 'nd', 'Nd', '~x@elsewhere.example')`);
  assert.ok(rec(alice, 'nd')?.e, 'the ended record is still there');
  alice.run('_e2eRenames.clear()');   // (as after a reload: only the device record is left)
  await held(alice, 'nd', 'case-only NICK');
  // The same line for a nick that is still linked changes nothing either.
  const { alice: a2, kb } = await linked();
  a2.run(`e2eOnPeerNick(${K(NET)}, 'ND', 'nd', '~x@elsewhere.example')`);
  assert.equal(a2.linked('nd'), kb);
});

test('FBL-2-1: a look-alike spelling in the server\'s session list does not take a linked or held nick\'s place', async () => {
  // nd|x and nd\x are one nick under IRC's case rules; the server lists the other spelling
  // as a stored session and marks it "keeps encryption off".
  const p = await pair();
  const { alice, bob, kb, ka, wire, deliver } = p;
  await deliver(alice, 'nd|x', await wire(bob, ka, 'renamed'), { prefix: 'nd|x!~b@host.example' });
  assert.equal(alice.linked('nd|x'), kb);
  alice.run(`E2E._serverHints = { peers: [${K(key('nd\\x'))}], channels: [], hasIdentity: true }`);
  alice.policy({ plain: [key('nd\\x')] });
  let out = await alice.type('nd|x', 'to the linked nick');
  assert.ok(out.wire, 'still encrypted with the linked chat\'s keys');
  assert.equal(alice.run(`_e2eCanon('nd|x', ${K(NET)})`), 'nd|x', 'the linked nick is a name E2E knows: the exact name wins');
  alice.run(`e2eOnPeerQuit(${K(NET)}, 'nd|x')`);
  out = await alice.type('nd|x', 'to the held nick');
  assert.ok(!out.plain, 'held, not ordinary IRC');
  assert.deepEqual(alice.clearLines(), []);
  // A renamed, unproven nick (page memory) the same way.
  const q = await pair();
  q.alice.run('_e2eAuthHosts.clear()');
  q.alice.run(`e2eOnPeerNick(${K(NET)}, 'nb', 'ne|x', '~b@host.example')`);
  q.alice.run(`E2E._serverHints = { peers: [${K(key('ne\\x'))}], channels: [], hasIdentity: true }`);
  q.alice.policy({ plain: [key('ne\\x')] });
  assert.ok(!(await q.alice.type('ne|x', 'to the renamed nick')).plain);
});

test('FBL-2-1: the hold stays while the nick\'s key answer is being worked on', async () => {
  const { alice } = await linked();
  alice.run(`e2eOnPeerQuit(${K(NET)}, 'nd')`);
  alice.policy({ plain: [key('nd')] });
  // The answer to the typed message's key request has arrived and is still processed (the
  // server can stretch that: the handler reads the account settings from it).
  alice.run(`E2E._pendingOn = { ${K(key('nd'))}: { t: Date.now(), answered: Date.now(), target: 'nd', nick: 'nd', cid: ${K(NET)}, req: 'r1', done: () => {} } }`);
  assert.equal(alice.run(`_e2eHoldFor(${K(key('nd'))})?.why`), 'unlinked');
  assert.equal(alice.run(`_e2eTargetGated('nd', ${K(NET)})`), false);
  alice.context.__t = 'a second line meanwhile';
  const out = await alice.run(`e2eEncryptOutgoing('nd', __t, ${K(NET)}, {})`);
  assert.notEqual(out, null, 'not released as ordinary IRC');
});

test('FBL-2-1: unproven renames with a proven user@host are followed a few at a time; the rest are held', async () => {
  const { alice, kb, bundleB } = await pair();
  for (let i = 0; i < 6; i++) alice.run(`e2eOnPeerNick(${K(NET)}, 'nb', 'alt${i}', '~b@host.example')`);
  assert.deepEqual([0, 1, 2, 3, 4, 5].map(i => alice.linked('alt' + i) === kb), [true, true, true, true, false, false]);
  assert.equal(alice.run(`_e2eHoldFor(${K(key('alt5'))})?.why`), 'renamed', 'not followed, but held');
  assert.equal(alice.linked('alt0'), kb, 'and none of the earlier ones was dropped');
  // The limit is for nicks nobody used. Writing to a further one still works: its key answer
  // (asked for by the typed message) continues the chat.
  alice.answers.alt5 = { type: 'e2e_bundle', bridge: true, bundle: bundleB };
  const out = await alice.type('alt5', 'to the sixth nick');
  assert.ok(out.wire, JSON.stringify(out));
  assert.equal(alice.linked('alt5'), kb);
});

test('FBL-2-1: an offer fragment, a waiting offer or the server\'s session list do not make a link void', async () => {
  const { alice, idB } = await linked();
  // One invisible line from whoever can speak as nd.
  alice.context.__o = { conn_id: NET, live: true, prefix: 'nd!~x@elsewhere.example' };
  await alice.run(`e2eDecryptIncoming('nd', 'alice', '[e2ex3dh]~aaaa~1~2~AAAA', __o)`);
  assert.ok(alice.run(`Object.keys(E2E._hdrFrags[${K(key('nd'))}] || {}).length`) > 0, 'the fragment is stored under nd');
  let out = await alice.type('nd', 'after the fragment');
  assert.ok(out.wire, 'still encrypted with the linked chat\'s keys');
  // The server lists nd as a stored session and marks it plain.
  alice.run(`E2E._serverHints = { peers: [${K(key('nd'))}], channels: [], hasIdentity: true }`);
  alice.policy({ plain: [key('nd')] });
  out = await alice.type('nd', 'after the list');
  assert.ok(out.wire);
  assert.deepEqual(alice.clearLines(), []);
  // The same for a nick that is only held (the server's list makes it "on, no session":
  // blocked either way, never ordinary IRC).
  alice.run(`e2eOnPeerQuit(${K(NET)}, 'nd')`);
  assert.equal(alice.run(`_e2eHoldFor(${K(key('nd'))})?.why`), 'unlinked');
  assert.equal(alice.run(`_e2eTargetGated('nd', ${K(NET)})`), false);
  assert.ok(!(await alice.type('nd', 'after the QUIT')).plain);
  assert.deepEqual(alice.clearLines(), []);
  alice.run(`E2E._serverHints = { peers: [], channels: [], hasIdentity: true }`);
  await held(alice, 'nd', 'fragment + QUIT');
});

test('FBL-2-1: with encryption locked after a reload, a linked or held nick is not released by the server\'s policy', async () => {
  const { alice, kb } = await linked();
  alice.run(`_e2eLsSet(_e2eHintKey(), { dm: [${K(kb)}], ch: [], pd: [${K(kb)}], px: [] })`);
  // Locked: no sessions, pins or settings in memory; the link store is device storage.
  alice.run(`E2E.keyReady = false; E2E.identityReady = false; E2E.state = null; delete E2E.dmSessions[${K(kb)}]; delete E2E.trustStore[${K(kb)}];`);
  alice.policy({ enabled: false, plain: [key('nd')] });
  const out = await alice.type('nd', 'typed while locked');
  assert.ok(!out.plain, 'not sent in clear');
  assert.deepEqual(alice.clearLines(), []);
  assert.equal(alice.run(`_e2eTargetGated('nd', ${K(NET)})`), false, 'not "ordinary IRC" on the server\'s word');
  assert.equal(alice.run(`e2eExplicitPending('nd', ${K(NET)})`), true);
  // /encrypt off on the locked page does not pretend the nick is released: it needs the unlock.
  alice.notices.length = 0;
  await alice.run(`handleEncryptCommand(['off', 'nd'], ${K(NET)}, 'nd')`);
  assert.ok(!alice.notices.some(n => /Encryption is off for nd/.test(n.text)), 'not reported as off');
  assert.ok(!(await alice.type('nd', 'after /encrypt off while locked')).plain);
});

// ═══ FBL-1-6 = FBL-2-3 (medium): public keys are not proof ═══════════════════════════════
test('FBL-1-6: a nick that answers a key request with a contact\'s public bundle is not linked to that contact\'s chat', async () => {
  const { alice, kb, bundleB } = await pair();
  const used = alice.run(`E2E.dmSessions[${K(kb)}].Ns`);
  // mallory sends one unreadable encrypted line (arms the 30-minute hold), then answers the
  // typed message's key request with a copy of nb's public key answer.
  alice.context.__w = '[e2edm2]' + btoa(JSON.stringify({ h: { d: b64(rand(65)), p: 0, n: 0 }, c: b64(rand(48)) }));
  alice.context.__o = { conn_id: NET, live: true, prefix: 'mallory!~m@m.example' };
  await alice.run(`e2eDecryptIncoming('mallory', 'alice', __w, __o)`);
  alice.answers.mallory = { type: 'e2e_bundle', bridge: true, bundle: bundleB };
  const out = await alice.type('mallory', 'hello stranger');
  assert.equal(alice.linked('mallory'), key('mallory'), 'not linked');
  assert.equal(rec(alice, 'mallory'), null);
  assert.ok(!alice.notices.some(n => /mallory is nb|continuing your encrypted chat|seems to be nb/.test(n.text)), 'the client does not say mallory is nb');
  assert.ok(out.blocked && !out.wire, 'the message is held (not sent with nb\'s keys to mallory, not in clear)');
  assert.match(out.reason, /mallory answered with the encryption keys of nb, but those keys are public/);
  assert.equal(alice.run(`!!E2E.dmSessions[${K(key('mallory'))}] || !!E2E.trustStore[${K(key('mallory'))}]`), false, 'and no session or pin for mallory');
  assert.equal(alice.run(`E2E.dmSessions[${K(kb)}].Ns`), used, 'nb\'s ratchet was not used');
});

test('FBL-1-6: a made-up bundle around a contact\'s public identity keys is never followed', async () => {
  const { alice, bundleB } = await pair();
  alice.run('_e2eAuthHosts.clear()');   // (as after a reload: the rename below is not proven)
  alice.run(`e2eOnPeerNick(${K(NET)}, 'nb', 'nd', '~b@host.example')`);
  alice.answers.nd = { type: 'e2e_bundle', bridge: true, bundle: { ...bundleB, signed_prekey: { key_id: 1, public_key: 'x', signature: 'x' } } };
  const out = await alice.type('nd', 'hello');
  assert.equal(alice.linked('nd'), key('nd'));
  assert.ok(out.blocked);
});

test('FBL-1-6: honest renames still continue the chat without a prompt, as "followed" until a message proves it', async () => {
  // (a) the IRC server announced the rename from the contact's own user@host.
  let { alice, bob, kb, ka, wire, deliver, bundleB } = await pair();
  alice.run(`e2eOnPeerNick(${K(NET)}, 'nb', 'nb|away', '~b@host.example')`);
  assert.equal(alice.linked('nb|away'), kb);
  assert.equal(rec(alice, 'nb|away').p, undefined, 'a NICK line and a user@host are the server\'s word: not proof');
  let out = await alice.type('nb|away', 'you there?');
  assert.ok(out.wire, 'encrypted, no question');
  assert.ok(alice.notices.some(n => /nb\|away seems to be nb under another nick.*encrypted with nb's keys: only nb can read them/.test(n.text)), 'said once, as what it is');
  assert.equal((await deliver(bob, 'alice', out.wire)).plaintext, 'you there?');
  alice.notices.length = 0;
  await alice.type('nb|away', 'second');
  assert.ok(!alice.notices.some(n => /seems to be/.test(n.text)), 'not repeated');
  await deliver(alice, 'nb|away', await wire(bob, ka, 'yes'), { prefix: 'nb|away!~b@host.example' });
  assert.equal(rec(alice, 'nb|away').p, 1, 'his encrypted reply proves it');
  assert.ok(alice.notices.some(n => /nb\|away is using nb's encryption keys: confirmed/.test(n.text)));
  // (b) the rename is not proven (page reloaded), the typed message asks, their key answer continues it.
  ({ alice, kb, bundleB } = await pair());
  alice.run('_e2eAuthHosts.clear()');
  alice.run(`e2eOnPeerNick(${K(NET)}, 'nb', 'nd', '~b@host.example')`);
  assert.equal(alice.linked('nd'), key('nd'), 'held, not linked');
  alice.answers.nd = { type: 'e2e_bundle', bridge: true, bundle: bundleB };
  out = await alice.type('nd', 'hello again');
  assert.ok(out.wire);
  assert.equal(alice.linked('nd'), kb);
  assert.equal(rec(alice, 'nd').p, undefined);
  // (c) a contact on this CryptIRC server under a nick this page never saw them take: the
  //     server's own answer for its account (not the nick holder's word over IRC).
  ({ alice, kb, bundleB } = await pair());
  alice.answers.newnick = { type: 'e2e_bundle', bridge: false, bundle: bundleB };
  out = await alice.type('newnick', 'hi');
  assert.ok(out.wire);
  assert.equal(alice.linked('newnick'), kb);
});

test('FBL-1-6: /encrypt on <nick> for a held nick continues the chat when the nick answers with the contact\'s keys', async () => {
  const { alice, bob, kb, deliver, bundleB } = await linked();
  alice.run(`e2eOnPeerQuit(${K(NET)}, 'nd')`);
  assert.equal(alice.linked('nd'), key('nd'));
  alice.answers.nd = { type: 'e2e_bundle', bridge: true, bundle: bundleB };
  alice.run(`_e2eFetchBundleQueued = (nick, k, cid) => { __out({ type: 'e2e_fetch_bundle', username: nick, conn_id: cid, req: E2E._pendingOn[k].req, wait_for_peer: true }); }`);
  await alice.run(`handleEncryptCommand(['on', 'nd'], ${K(NET)}, 'nd')`);
  for (let i = 0; i < 200 && alice.linked('nd') !== kb; i++) await tick();
  assert.equal(alice.linked('nd'), kb, 'the "encrypted on purpose" mark the command writes does not make the link void');
  assert.equal(rec(alice, 'nd').p, undefined, 'followed, not proven');
  assert.ok(alice.notices.some(n => /nd seems to be nb under another nick/.test(n.text)));
  const out = await alice.type('nd', 'after /encrypt on');
  assert.ok(out.wire);
  assert.equal((await deliver(bob, 'alice', out.wire)).plaintext, 'after /encrypt on');
});

// ═══ FBL-2-2 (medium): the linked nick is bound to the contact's identity ════════════════
test('FBL-2-2: another identity\'s offer under a linked nick is refused with a warning, not trusted as a first contact', async () => {
  const { alice, kb, idB } = await linked();
  const mallory = await identity();
  let reached = 0;
  alice.context.x3dhRespond = async () => { reached++; throw new Error('E2E_TEST_REACHED'); };
  alice.context.__line = '[e2ex3dh]' + btoa(JSON.stringify(await offerFrom(alice, mallory)));
  alice.context.__o = { conn_id: NET, live: true, prefix: 'nd!~m@m.example' };
  await alice.run(`e2eDecryptIncoming('nd', 'alice', __line, __o)`);
  assert.equal(alice.run(`!!E2E.trustStore[${K(key('nd'))}]`), false, 'no pin for the other identity');
  assert.equal(reached, 0, 'refused before any key agreement');
  assert.equal(alice.linked('nd'), kb, 'the proven link stands: the window is not taken over');
  assert.ok(alice.notices.some(n => /Someone using the nick nd asked to start an encrypted chat with a DIFFERENT encryption identity than nb/.test(n.text)), 'the user is warned');
  assert.ok(alice.notices.some(n => n.extras?.e2eFixCode === 'other-identity'), 'with a How to fix entry');
  const guide = alice.run(`_e2eFixGuide('other-identity', ${K(NET)}, 'nd')`);
  assert.match(guide.title, /nd is not using nb's encryption identity/);
  assert.equal(guide.you[1].cmd, '/encrypt on nd');
  assert.ok(guide.you[1].confirm, 'a separate chat needs the user\'s confirmation');
  // Not either while another identity waits for /encrypt accept on the contact's own chat
  // (anyone can raise that flag with one offer): the pin is still the trusted one.
  alice.run(`Object.assign(E2E.trustStore[${K(kb)}], { keyChanged: true, pendingFingerprint: 'v2:OTHER' })`);
  alice.context.__line = '[e2ex3dh]' + btoa(JSON.stringify(await offerFrom(alice, await identity())));
  await alice.run(`e2eDecryptIncoming('nd', 'alice', __line, __o)`);
  assert.equal(alice.run(`!!E2E.trustStore[${K(key('nd'))}]`), false, 'still bound to the pinned identity');
  assert.equal(reached, 0);
  alice.run(`Object.assign(E2E.trustStore[${K(kb)}], { keyChanged: false, pendingFingerprint: null })`);
  // The contact's own identity under that nick is not "another identity".
  alice.context.__line = '[e2ex3dh]' + btoa(JSON.stringify(await offerFrom(alice, idB)));
  await alice.run(`e2eDecryptIncoming('nd', 'alice', __line, __o)`);
  assert.equal(reached, 1, 'nb\'s own offer goes on to the key agreement');
});

test('FBL-2-1 / FBL-2-2: an offer waiting under a linked nick neither breaks the contact\'s messages nor takes the window', async () => {
  const { alice, bob, kb, ka, wire, deliver, idB } = await linked();
  const mallory = await identity();
  let reached = 0;
  alice.context.x3dhRespond = async () => { reached++; throw new Error('E2E_TEST_REACHED'); };
  // The server relays a self-signed offer "from nd" (it waits for nd's first message).
  await alice.event({ type: 'e2e_x3dh_header', from_nick: 'nd', conn_id: NET, header: await offerFrom(alice, mallory) });
  assert.ok(alice.run(`!!E2E._pendingIncomingX3DH[${K(key('nd'))}]`), 'the offer waits under nd');
  assert.equal(alice.linked('nd'), kb, 'the link still counts');
  // The contact's next message under nd still opens with the chat's keys.
  const r = await deliver(alice, 'nd', await wire(bob, ka, 'still me'), { prefix: 'nd!~b@host.example' });
  assert.equal(r.plaintext, 'still me');
  assert.equal(r.encrypted, true);
  // A line the chat's keys do not open belongs to that offer: handled under nd itself, where
  // the other identity is refused (no pin, no session, no key agreement).
  const junk = '[e2edm2]' + btoa(JSON.stringify({ h: { d: b64(rand(65)), p: 0, n: 0 }, c: b64(rand(48)) }));
  const x = await deliver(alice, 'nd', junk, { prefix: 'nd!~m@m.example' });
  assert.match(String(x.plaintext), /under another encryption identity than the contact this nick was continuing/);
  assert.equal(reached, 0);
  assert.equal(alice.run(`!!E2E.trustStore[${K(key('nd'))}] || !!E2E.dmSessions[${K(key('nd'))}]`), false);
  assert.equal(alice.linked('nd'), kb);
  assert.ok((await alice.type('nd', 'reply')).wire, 'and replies stay encrypted with the contact\'s keys');
  // The contact's own identity offering under nd (a restart from the new nick) goes on to the key agreement.
  await alice.event({ type: 'e2e_x3dh_header', from_nick: 'nd', conn_id: NET, header: await offerFrom(alice, idB) });
  await deliver(alice, 'nd', '[e2edm2]' + btoa(JSON.stringify({ h: { d: b64(rand(65)), p: 0, n: 0 }, c: b64(rand(48)) })), { prefix: 'nd!~b@host.example' });
  assert.equal(reached, 1);
});

test('FBL-2-2: the same for a nick that is only followed or held; a followed nick is held from then on', async () => {
  const { alice, kb } = await pair();
  alice.run(`e2eOnPeerNick(${K(NET)}, 'nb', 'nb_', '~b@host.example')`);
  assert.equal(alice.linked('nb_'), kb);
  const mallory = await identity();
  alice.context.x3dhRespond = async () => { throw new Error('E2E_TEST_REACHED'); };
  alice.context.__h = await offerFrom(alice, mallory);
  const r = await alice.run(`e2eEstablishResponderSession('nb_', __h, { connId: ${K(NET)} })`).catch(e => ({ threw: e.message }));
  assert.equal(r.why, 'other-identity', JSON.stringify(r));
  assert.equal(alice.run(`!!E2E.trustStore[${K(key('nb_'))}]`), false);
  assert.equal(alice.linked('nb_'), key('nb_'), 'no longer followed');
  assert.equal(alice.run(`_e2eHoldFor(${K(key('nb_'))})?.why`), 'unlinked', 'held instead');
  // The automatic key request of a typed message that gets another identity: no new chat by itself.
  const bundleM = { identity_dh_key: mallory.dh, identity_sign_key: mallory.sign, signed_prekey: { key_id: 1, public_key: mallory.dh, signature: await signB64(mallory, Buffer.from(mallory.dh, 'base64')) } };
  alice.answers['nb_'] = { type: 'e2e_bundle', bridge: true, bundle: bundleM };
  const out = await alice.type('nb_', 'still you?');
  assert.ok(out.blocked);
  assert.match(out.reason, /nb_ answered with another encryption identity than nb/);
  assert.equal(alice.run(`!!E2E.trustStore[${K(key('nb_'))}]`), false);
});

// ═══ FBL-9-3 (medium): /encrypt off, then /encrypt on ════════════════════════════════════
test('FBL-9-3: a chat turned off and then encrypted on purpose again is held by the sealed settings, not by the server\'s list', async () => {
  const f = engine('alice');
  const k = key('erin');
  f.run(`E2E.state.dm[${K(k)}] = { on: 0, n: 4 }`);
  f.run(`e2eCheckOptOutSlot = async () => 'empty'`);   // (the saved session slot is empty)
  // /encrypt on erin: marked on purpose; the keys have not arrived (and may never).
  f.run(`e2eMarkDmExplicit(${K(k)}, true)`);
  assert.deepEqual(JSON.parse(f.run(`JSON.stringify(E2E.state.dm[${K(k)}])`)), { on: 0, n: 4, x: 1 });
  f.policy({ explicit: [k] });          // the server confirms the entry …
  f.policy({ explicit: [] });           // … and then drops it
  let out = await f.type('erin', 'typed after the server dropped its entry');
  assert.ok(!out.plain, 'not sent in clear');
  assert.ok(out.blocked, 'held');
  assert.match(out.reason, /Encryption is on for this chat but isn't set up/);
  assert.equal(f.run(`_e2eDmExplicit(${K(k)})`), true, 'still encrypted on purpose (sealed)');
  // With "account off" / "erin keeps encryption off" from the same server.
  f.policy({ enabled: false, explicit: [], plain: [k] });
  assert.equal(f.run(`_e2eDmGated(${K(k)})`), false);
  out = await f.type('erin', 'typed after the server also said plain');
  assert.ok(!out.plain);
  assert.deepEqual(f.clearLines(), []);
  // Another device with the same version of the "off" entry keeps the mark when it merges.
  f.context.__dst = { v: 1, seq: 1, trust: {}, ch: {}, dm: { [k]: { on: 0, n: 4 } } };
  f.context.__src = { v: 1, seq: 2, trust: {}, ch: {}, dm: { [k]: { on: 0, n: 4, x: 1 } } };
  f.run('_e2eMergeStateInto(__dst, __src)');
  assert.equal(f.context.__dst.dm[k].x, 1);
  // A page locked after a reload knows it from this device's record.
  f.run('_e2eHintsRefresh()');
  assert.ok(f.run('_e2eHints().px').includes(k));
  // /encrypt off drops the mark again (a newer version).
  f.run(`_e2eStateSetDm(${K(k)}, false, true)`);
  assert.equal(f.run(`E2E.state.dm[${K(k)}].x`), undefined);
  assert.equal(f.run(`_e2eDmAuthExplicit(${K(k)})`), false);
});

// ═══ FBL-9-4 (low): the queued plain line ════════════════════════════════════════════════
function appFn(name) {
  const at = APP.indexOf(`function ${name}(`);
  assert.ok(at >= 0, name);
  return APP.slice(at, APP.indexOf('\n}\n', at) + 2);
}
test('FBL-9-4: a plain line still in the queue is not sent once its chat is encrypted on purpose (no session yet) or held', async () => {
  const f = engine('alice');
  f.run(`var _pmAutoReplyFrames = new WeakSet(), _queuedGatedPlain = new WeakMap(), _heldSince = new Map(), _rateRows = new WeakMap();
    ${appFn('_queuedChatMatch')}\n${appFn('_queuedPlainVerdict')}`);
  const verdict = raw => { f.context.__m = { type: 'send', conn_id: NET, raw }; return f.run('_queuedPlainVerdict(__m)'); };
  assert.equal(verdict('PRIVMSG erin :queued while the chat was plain'), 'send');
  // /encrypt on erin ran (here or on another device) and its key request ended without keys.
  f.run(`E2E.state.dm[${K(key('erin'))}] = { x: 1, n: 1 }`);
  let v = verdict('PRIVMSG erin :queued while the chat was plain');
  assert.equal(v?.refuse, true, 'not sent');
  assert.equal(v.restoreDraft, true, 'the text goes back to the composer');
  // A renamed contact that is not proven (the rename arrived while the line waited).
  const { alice } = await pair();
  alice.run(`var _pmAutoReplyFrames = new WeakSet(), _queuedGatedPlain = new WeakMap(), _heldSince = new Map(), _rateRows = new WeakMap();
    ${appFn('_queuedChatMatch')}\n${appFn('_queuedPlainVerdict')}`);
  alice.run('_e2eAuthHosts.clear()');
  alice.run(`e2eOnPeerNick(${K(NET)}, 'nb', 'nd', '~b@host.example')`);
  alice.context.__m = { type: 'send', conn_id: NET, raw: 'PRIVMSG nd :queued for the nick before the rename' };
  v = alice.run('_queuedPlainVerdict(__m)');
  assert.equal(v?.refuse, true);
  // Ordinary chats and CTCP requests are not affected.
  assert.equal(verdict('PRIVMSG dave :hello'), 'send');
  assert.equal(verdict('PRIVMSG erin :\x01VERSION\x01'), 'send');
});

// ═══ FBL-9-5 (low): recipient lists and nick@host ════════════════════════════════════════
test('FBL-9-5: "a,b" and "nick@server" do not carry clear text to a chat that is encrypted on purpose or held', async () => {
  const f = engine('alice');
  f.run(`E2E.state.dm[${K(key('erin'))}] = { x: 1, n: 1 }`);   // /encrypt on erin, no session yet
  for (const target of ['erin,dave', 'dave,erin', 'erin@irc.example.net', 'erin!u@host.example']) {
    f.frames.length = 0;
    const out = await f.type(target, `to ${target}`);
    assert.ok(!out.plain, `${target}: not sent in clear`);
    assert.equal(f.run(`e2eTargetState(${K(target)}, { conn_id: ${K(NET)} }).mode`), 'blocked', target);
  }
  assert.match(f.run(`e2eTargetState('erin,dave', { conn_id: ${K(NET)} }).reason`), /erin.*send to each recipient separately/);
  // Lists and forms of ordinary chats still go out as they did.
  assert.equal(f.run(`e2eTargetState('dave,frank', { conn_id: ${K(NET)} }).mode`), 'none');
  assert.equal(f.run(`e2eTargetState('dave@irc.example.net', { conn_id: ${K(NET)} }).mode`), 'none');
  // A held nick (its link ended) in a list.
  const { alice } = await linked();
  alice.run(`e2eOnPeerQuit(${K(NET)}, 'nd')`);
  assert.equal(alice.run(`e2eTargetState('dave,nd', { conn_id: ${K(NET)} }).mode`), 'blocked');
  assert.ok(!(await alice.type('dave,nd', 'to both')).plain);
});

// ═══ FBL-9-6 (low): /encrypt peer-off ends when they encrypt again ═══════════════════════
test('FBL-9-6: "send normally" ends on an encrypted message that arrived after the choice, also when it was held or replayed', async () => {
  for (const how of ['held while locked', 'replayed after a reconnect']) {
    const { alice, bob, kb, ka, wire, deliver } = await pair();
    await alice.run(`handleEncryptCommand(['peer-off', 'nb'], ${K(NET)}, 'nb')`);
    assert.equal(alice.run(`E2E.state.dm[${K(kb)}].po`), 1);
    alice.policy({ plain: [kb] });
    assert.equal(alice.run(`_e2eTargetGated('nb', ${K(NET)})`), true, 'messages go out normally, as chosen');
    const pt = alice.run(`E2E.state.dm[${K(kb)}].pt`) || Date.now();
    // A line from before the choice (old history) does not end it.
    const old = await deliver(alice, 'nb', await wire(bob, ka, 'sent before your choice'), { live: false, held: how.startsWith('held'), at: pt - 60000 });
    assert.equal(old.plaintext, 'sent before your choice');
    assert.equal(alice.run(`E2E.state.dm[${K(kb)}].po`), 1, `${how}: an older line keeps the choice`);
    // nb turned encryption back on and wrote; this page gets the line held / replayed.
    const r = await deliver(alice, 'nb', await wire(bob, ka, 'I encrypt again'), { live: false, held: how.startsWith('held'), at: pt + 2000 });
    assert.equal(r.plaintext, 'I encrypt again');
    assert.equal(alice.run(`E2E.state.dm[${K(kb)}].po`), undefined, `${how}: the choice ended`);
    alice.policy({});   // (the server drops its mark when it sees their ciphertext)
    assert.equal(alice.run(`_e2eTargetGated('nb', ${K(NET)})`), false, `${how}: replies are encrypted again`);
  }
  // app.js passes the time of a replayed line.
  assert.match(APP, /at: ev\.replayed&&Number\(ev\.ts\)>0\?Number\(ev\.ts\)\*1000:undefined/);
});

// ═══ FBL-9-7 (low): the device hint record ═══════════════════════════════════════════════
test('FBL-9-7: /encrypt off for one chat keeps the rest of the device hint record (pd, px, ao)', async () => {
  const { alice, kb } = await pair();
  const other = key('carol'), pinned = key('pinned-only'), purpose = key('frank');
  alice.run(`_e2eLsSet(_e2eHintKey(), { dm: [${K(kb)}, ${K(other)}], ch: ['#room'], pd: [${K(kb)}, ${K(other)}, ${K(pinned)}], px: [${K(purpose)}], ao: true })`);
  // The server answers the stored-key check; the settings save does not get through.
  alice.run(`_e2eReq = async () => ({ channels: [], peers: [${K(kb)}] });
    _e2eCloseSessionSlot = async () => true; _e2eDropSession = async k => { delete E2E.dmSessions[k]; };`);
  await alice.run(`handleEncryptCommand(['off', 'nb'], ${K(NET)}, 'nb')`);
  assert.equal(alice.run(`E2E.state.dm[${K(kb)}].on`), 0, '/encrypt off ran');
  const h = alice.run('_e2eHints()');
  assert.ok(!h.dm.includes(kb) && !h.pd.includes(kb), 'the chat that was turned off is gone');
  assert.ok(h.dm.includes(other) && h.pd.includes(other) && h.pd.includes(pinned), 'the other chats stay known as encrypted');
  assert.deepEqual([...h.px], [purpose], 'and the one encrypted on purpose');
  assert.equal(h.ao, true, 'and the owner\'s "off"');
  assert.equal(h.pdKnown, true);
});

// ═══ FBL-9-8 (low): a mark recorded by a lookup is said ══════════════════════════════════
test('FBL-9-8: when a lookup records "keeps encryption off", the chat says that the message goes out normally', async () => {
  const f = engine('alice');
  // oscar is an account on this server that keeps encryption off: the server records the mark
  // (it expires) and answers "setup".
  f.answers.oscar = frame => {
    f.policy({ plain: [key('oscar')], plain_expires: { [key('oscar')]: Math.floor(Date.now() / 1000) + 6 * 3600 }, server_now: Math.floor(Date.now() / 1000) });
    void f.event({ type: 'e2e_bundle_missing', conn_id: frame.conn_id, req: frame.req, reason: 'peer-setup' });
  };
  const out = await f.type('oscar', 'hello oscar');
  assert.ok(out.plain, 'a first contact who keeps encryption off: ordinary IRC, as before');
  assert.ok(f.notices.some(n => n.target === 'oscar' && /oscar keeps encryption off, so your messages to oscar are sent normally/.test(n.text)), 'and the chat says so');
});
