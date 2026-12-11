// Second Fable E2E audit, area 9, FB2-9-3 (round 2, fixer Q2): an encrypted private chat is
// known under the connection id the server assigns. The first fix held the same nick on
// another connection only when the server named both entries as the same IRC server; a lying
// server that keeps listing the old id and names the new entry another server got the next
// typed line in clear. Now any other connection's encrypted chat with that nick holds it,
// and the user is asked once per nick and connection (Send unencrypted / Set up encryption /
// Cancel), unless the nick's key answer proves the old chat's pinned identity.
// No servers and no browser: static/e2e.js runs in node vm contexts; the "server" is a function
// that answers the page's frames, so it can lie. The question dialog is replaced by a stub
// (_e2eMovedQuestion) that records what it was asked and gives the test's answer.
// Usage: node scripts/test-e2e-fb2-Q2.mjs [path/to/e2e.js]   (pass another revision's file to
// see what fails there)
import assert from 'node:assert/strict';
import { webcrypto } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import vm from 'node:vm';

const ENGINE = readFileSync(process.argv[2] || new URL('../static/e2e.js', import.meta.url), 'utf8');
const NET = '0f7e3c1a-1111-4222-8333-944455556666';
const NET2 = '0f7e3c1a-1111-4222-8333-944455556667';
const NET3 = '0f7e3c1a-1111-4222-8333-944455556668';
const key = (nick, net = NET) => `@${net}:${nick}`;
const K = JSON.stringify;
const fastTimer = (fn, ms) => { const t = setTimeout(fn, Math.min(ms || 0, 20)); t.unref?.(); return t; };
const tick = () => new Promise(r => setImmediate(r));
async function settle(n = 40) { for (let i = 0; i < n; i++) await tick(); }

// One page of `me`. `locked`: encryption not unlocked on this page (no sealed state).
// `storage`: this browser's localStorage (empty: a new or signed-out browser).
function engine(me = 'alice', { locked = false, policy = {}, storage = new Map(), networks = null } = {}) {
  const notices = [], frames = [];
  const localStorage = { getItem: k => storage.has(k) ? storage.get(k) : null, setItem: (k, v) => storage.set(k, String(v)), removeItem: k => storage.delete(k) };
  const context = vm.createContext({
    crypto: webcrypto, TextEncoder, TextDecoder, atob, btoa, localStorage, console, structuredClone, performance,
    currentUser: me, setTimeout: fastTimer, clearTimeout: t => clearTimeout(t), getNick: () => me,
    networks: networks || [{ config: { id: NET, server: 'irc.example.net' }, connected: true }], buffers: {}, active: null,
    getBuf: (c, t) => (context.buffers[`${c}/${String(t).toLowerCase()}`] ||= []),
    sysMsg: (cid, target, text, kind, extras) => notices.push({ cid, target, text, extras }),
    _isServiceNick: () => false, _dmTarget: n => n, updateE2EIndicator: () => {}, showToast: t => notices.push({ text: t }),
    isIgnored: () => false, _e2eRealTarget: n => n, getPmSettings: () => ({ enabled: false }), isPmAllowedFor: () => true,
    _setMsgSendState: () => {}, _unsentPlainDrafts: new Map(), _sentMsgs: [],
  });
  context.window = context;
  let server = null;
  const out = frame => { frames.push(frame); if (server) setImmediate(() => { try { server(frame); } catch (e) { console.error(e); } }); return true; };
  context.wsend = out;
  context.__out = out;
  const run = code => vm.runInContext(code, context);
  run(ENGINE);
  run(`saveSession = async (nick, session) => { E2E.dmSessions[nick] = session; };
    _e2eWriteDeviceSession = async () => {};
    _e2eFetchSession = async () => null;
    _e2eRequestSession = async () => ({ blob: '', floor_blob: '' });
    _e2eRefreshAccountState = async () => true;
    _e2eWatchMissingOffer = () => {};
    _e2eWs = async msg => { __out(msg); return true; };
    e2eSaveState = async () => true;
    _e2eReadyToSendInner = async () => true;
    _e2ePlainContextCurrent = () => true;
    updateE2EIndicator = () => {};
    _wsReady = () => true;
    E2E._vaultUp = true; E2E._dmPolicyPending = null;`);
  if (!locked) run(`E2E.keyReady = true; E2E.identityReady = true; E2E._bootPhase = 'ready'; E2E._krReceived = true;
    E2E.state = { v: 1, seq: 1, idfp: 'own', trust: {}, ch: {}, dm: {} };`);
  const event = async ev => { context.__ev = ev; return run('e2eHandleEvent(__ev)'); };
  const setPolicy = p => { context.__p = { enabled: true, asked: true, explicit: [], plain: [], ...p }; run('e2eOnDmPolicy(__p)'); };
  if (policy) { setPolicy(policy); run('E2E._dmPolicyPending = null'); }
  const e = { run, context, notices, frames, event, policy: setPolicy, storage };
  // An honest server for a nick that is not one of its accounts: nothing for a lookup that did
  // not ask the nick ("unsupported"), no answer from the nick otherwise.
  e.answers = {};
  server = frame => {
    if (frame.type !== 'e2e_fetch_bundle') return;
    const custom = e.answers[String(frame.username).toLowerCase()];
    if (typeof custom === 'function') return void custom(frame);
    void event(custom ? { ...custom, conn_id: frame.conn_id, req: frame.req, username: frame.username }
      : { type: 'e2e_bundle_missing', conn_id: frame.conn_id, req: frame.req, reason: frame.wait_for_peer ? 'unconfirmed' : 'unsupported' });
  };
  // What app.js does with a typed message: encrypt (or not) and queue the line.
  e.type = async (nick, text, net = NET) => {
    context.__t = text; context.__a = {};
    const res = await run(`e2eEncryptOutgoing(${K(nick)}, __t, ${K(net)}, { auto: true, approval: __a })`);
    if (res === null) { frames.push({ type: 'send', conn_id: net, raw: `PRIVMSG ${nick} :${text}` }); return { plain: true }; }
    if (typeof res !== 'string') return { blocked: true, reason: run('E2E.lastBlockReason') };
    return { wire: res };
  };
  e.clearLines = () => frames.filter(f => f.type === 'send' && /^(PRIVMSG|NOTICE) \S+ :(?!\[e2e(dm2|x3dh)\])/.test(f.raw || '')).map(f => f.raw);
  e.policyFrames = () => frames.filter(f => f.type === 'e2e_set_dm_policy');
  return e;
}

// The question: a stub that records what it was asked and answers in turn (the last answer
// repeats). /encrypt off and its key-store reads are answered like an honest server.
function answering(f, ...answers) {
  f.asked = [];
  f.context.__ask = (cid, nick, from) => { f.asked.push({ cid, nick, from }); return Promise.resolve(answers.length > 1 ? answers.shift() : answers[0]); };
  f.run(`_e2eMovedQuestion = (...a) => __ask(...a);
    _e2eReq = async (msg, type) => type === 'e2e_keyring' ? { peers: [], channels: [] } : null;
    _e2eCloseSessionSlot = async () => true;
    e2eCheckOptOutSlot = async () => 'empty';`);
  return f;
}
// bob's chat on the first connection: a session's pinned identity, sealed as encrypted.
function encryptedBob(f, net = NET, nick = 'bob') {
  const k = key(nick, net);
  f.run(`E2E.trustStore[${K(k)}] = { fingerprint: 'fp-${nick}' }; E2E.state.dm[${K(k)}] = { on: 1, n: 1 }; E2E.state.trust[${K(k)}] = { fp: 'fp-${nick}' };`);
}
// The lying server: it keeps listing bob's connection and names the new entry (the same IRC
// network, as it runs the IRC connection) another server.
const LYING = () => [{ config: { id: NET, server: 'irc.example.net', label: 'Example' }, connected: true },
  { config: { id: NET2, server: 'irc.elsewhere.example', label: 'Elsewhere' }, connected: true }];

test('FB2-9-3 (round 2): old connection still listed, new entry named another server: held and asked; "someone else" sends once, then without asking, also after a reload', async () => {
  const f = answering(engine('alice', { networks: LYING() }), 'plain');
  encryptedBob(f);
  let out = await f.type('bob', 'the door code is 4711', NET2);
  assert.equal(f.asked.length, 1, 'asked once (base: sent in clear without a question)');
  assert.equal(f.asked[0].nick, 'bob');
  assert.equal(f.asked[0].cid, NET2);
  assert.equal(f.asked[0].from, key('bob'), 'names the encrypted chat on the other connection');
  // The key request went to bob on this connection first (his answer could have proved him).
  assert.ok(f.frames.some(x => x.type === 'e2e_fetch_bundle' && x.username === 'bob' && x.conn_id === NET2 && x.wait_for_peer === true));
  assert.ok(out.plain, 'the answer sends the line');
  assert.deepEqual(f.clearLines(), ['PRIVMSG bob :the door code is 4711'], 'once');
  // Remembered in the sealed settings: /encrypt off for bob here.
  assert.equal(f.run(`E2E.state.dm[${K(key('bob', NET2))}]?.on`), 0);
  assert.equal(f.run(`E2E.state.dm[${K(key('bob'))}].on`), 1, 'the other chat stays encrypted');
  out = await f.type('bob', 'and again', NET2);
  assert.ok(out.plain);
  assert.equal(f.asked.length, 1, 'not asked again');
  // A reload (or another browser of the account): the sealed settings say it.
  const g = answering(engine('alice', { networks: LYING() }), 'cancel');
  g.context.__st = JSON.parse(JSON.stringify(f.run('E2E.state')));
  g.run(`E2E.state = __st; E2E.trustStore[${K(key('bob'))}] = { fingerprint: 'fp-bob' };`);
  out = await g.type('bob', 'after the reload', NET2);
  assert.ok(out.plain);
  assert.equal(g.asked.length, 0);
  // The chat on bob's own connection is not asked about.
  assert.equal(g.run(`_e2eHoldFor(${K(key('bob'))})`), null);
});

test('FB2-9-3 (round 2): base sends the line in clear on the lying server\'s names; the fix holds it until answered (Cancel keeps it held)', async () => {
  const f = answering(engine('alice', { networks: LYING() }), 'cancel');
  encryptedBob(f);
  const out = await f.type('bob', 'the door code is 4711', NET2);
  assert.ok(!out.plain, 'not sent in clear');
  assert.deepEqual(f.clearLines(), []);
  assert.equal(f.asked.length, 1);
  assert.ok(out.blocked, 'Cancel: held, the draft stays');
  assert.equal(f.run(`E2E.state.dm[${K(key('bob', NET2))}]`), undefined, 'Cancel is no answer');
  assert.equal(f.run(`_e2eHoldFor(${K(key('bob', NET2))})?.why`), 'moved');
  assert.equal(f.run(`e2eExplicitPending('bob', ${K(NET2)})`), true, 'closed lock, queue and lists hold');
  await f.type('bob', 'again', NET2);
  assert.equal(f.asked.length, 2, 'asked again after Cancel');
  assert.deepEqual(f.clearLines(), []);
  // A file link or /notice (no typed message): held, no question.
  f.context.__t = 'https://files.example/x';
  assert.notEqual(await f.run(`e2eEncryptOutgoing('bob', __t, ${K(NET2)}, {})`), null);
  assert.equal(f.asked.length, 2);
});

test('FB2-9-3 (round 2): the same with automatic encryption off (the audit\'s second path): held and asked, not sent as an ordinary chat', async () => {
  const f = answering(engine('alice', { networks: LYING(), policy: { enabled: false } }), 'cancel');
  encryptedBob(f);
  assert.equal(f.run(`_e2eTargetGated('bob', ${K(NET2)})`), false);
  const out = await f.type('bob', 'the door code is 4711', NET2);
  assert.ok(!out.plain);
  assert.deepEqual(f.clearLines(), []);
  assert.equal(f.asked.length, 1);
  // Another nick follows the account's "off" as before.
  assert.ok((await f.type('carol', 'hi', NET2)).plain);
  assert.equal(f.asked.length, 1);
});

test('FB2-9-3 (round 2): "Set up encryption" runs /encrypt on for the nick here; later lines wait for its keys without asking', async () => {
  const f = answering(engine('alice', { networks: LYING() }), 'encrypt');
  encryptedBob(f);
  let out = await f.type('bob', 'hello', NET2);
  await settle();
  assert.ok(out.blocked);
  assert.match(out.reason, /being set up/);
  assert.equal(f.run(`E2E.state.dm[${K(key('bob', NET2))}]?.x`), 1, '/encrypt on bob ran here');
  assert.ok(f.policyFrames().some(p => (p.explicit_add || []).includes(key('bob', NET2))));
  out = await f.type('bob', 'hello again', NET2);
  assert.ok(!out.plain);
  assert.equal(f.asked.length, 1, 'not asked again');
  assert.deepEqual(f.clearLines(), []);
});

const b64 = bytes => Buffer.from(bytes).toString('base64');
async function bobIdentity() {
  const dh = await webcrypto.subtle.generateKey({ name: 'ECDH', namedCurve: 'P-256' }, true, ['deriveBits']);
  const sign = await webcrypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign', 'verify']);
  const spk = await webcrypto.subtle.generateKey({ name: 'ECDH', namedCurve: 'P-256' }, true, ['deriveBits']);
  const id = { dh: b64(new Uint8Array(await webcrypto.subtle.exportKey('raw', dh.publicKey))),
    sign: b64(new Uint8Array(await webcrypto.subtle.exportKey('raw', sign.publicKey))) };
  const spkPub = b64(new Uint8Array(await webcrypto.subtle.exportKey('raw', spk.publicKey)));
  const sig = b64(new Uint8Array(await webcrypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, sign.privateKey, Buffer.from(spkPub, 'base64'))));
  return { ...id, bundle: { identity_dh_key: id.dh, identity_sign_key: id.sign, signed_prekey: { key_id: 1, public_key: spkPub, signature: sig } } };
}
test('FB2-9-3 (round 2): a key answer with the old chat\'s pinned identity continues encrypted without a question; another identity is refused', async () => {
  // (Q's comparison, unchanged: the answer is compared with the pin of the chat on the other
  // connection.)
  const bob = await bobIdentity(), mallory = await bobIdentity();
  // (bridge: answered over IRC by the nick's CryptIRC; without: by this server for one of its
  // own accounts, where the audit saw a silent new first contact.)
  for (const [who, answer, bridge] of [['bob', bob, true], ['mallory', mallory, true], ['mallory', mallory, false]]) {
    const f = answering(engine('alice', { networks: LYING() }), 'plain');
    f.context.__id = { dhKeyPair: await webcrypto.subtle.generateKey({ name: 'ECDH', namedCurve: 'P-256' }, true, ['deriveBits']),
      signKeyPair: await webcrypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign', 'verify']) };
    f.run(`E2E.identityKeys = __id;
      _e2eRequestSession = async p => p === '__state__' ? { blob: 'sealed' } : { blob: '', floor_blob: '' };
      _e2eDecodeState = async () => JSON.parse(JSON.stringify(E2E.state));`);
    const fp = await f.run(`computeIdentityFingerprint(${K(bob.dh)}, ${K(bob.sign)})`);
    f.run(`E2E.trustStore[${K(key('bob'))}] = { fingerprint: ${K(fp)} }; E2E.state.dm[${K(key('bob'))}] = { on: 1, n: 1 }; E2E.state.trust[${K(key('bob'))}] = { fp: ${K(fp)} };`);
    f.answers.bob = { type: 'e2e_bundle', bridge, bundle: answer.bundle };
    // (Real key agreement: the answer's wait must not run out after the test's usual 20 ms.)
    f.context.setTimeout = (fn, ms) => { const t = setTimeout(fn, Math.min(ms || 0, 3000)); t.unref?.(); return t; };
    const out = await f.type('bob', 'hi', NET2);
    assert.equal(f.asked.length, 0, `${who}: no question`);
    assert.deepEqual(f.clearLines(), [], `${who}: nothing in clear`);
    if (who === 'bob') assert.ok(out.wire, `bob's own identity: encrypted (${JSON.stringify(out)})`);
    else assert.match(out.reason || '', /another encryption identity/, 'another identity: refused');
  }
});

test('FB2-9-3 (round 2): no question for a nick with no encrypted chat anywhere, a chat turned off there, services, channels, or a chat on its own connection', async () => {
  const f = answering(engine('alice', { networks: LYING() }), 'cancel');
  encryptedBob(f);
  assert.ok((await f.type('carol', 'hi carol', NET2)).plain, 'carol: an ordinary chat');
  assert.equal(f.asked.length, 0);
  f.run(`E2E.state.dm[${K(key('dave'))}] = { on: 0, n: 2 }`);
  assert.equal(f.run(`_e2eHoldFor(${K(key('dave', NET2))})`), null, 'turned off there: no reason');
  // Services nicks are never held.
  f.run(`E2E.state.dm[${K(key('NickServ'))}] = { on: 1, n: 1 }; _isServiceNick = n => /^nickserv$/i.test(n)`);
  assert.equal(f.run(`_e2eHoldFor(${K(key('nickserv', NET2))})`), null);
  // Channels.
  assert.equal(f.run(`_e2eHoldFor(${K(key('#bob', NET2))})`), null);
  assert.equal(f.run(`e2eTargetState('#room', { conn_id: ${K(NET2)} }).mode`), 'none');
  // bob's own chat.
  assert.equal(f.run(`_e2eHoldFor(${K(key('bob'))})`), null);
  // The same nick in another case or a look-alike width counts (wide fold).
  assert.equal(f.run(`_e2eHoldFor(${K(key('Bob', NET2))})?.why`), 'moved');
  assert.equal(f.asked.length, 0);
});

test('FB2-9-3 (round 2): a re-added network (old id gone) still holds; two connections to one network ask once per encrypted nick', async () => {
  const f = answering(engine('alice', { networks: [{ config: { id: NET2, server: 'irc.example.net' }, connected: true }] }), 'plain');
  encryptedBob(f);
  assert.equal(f.run(`_e2eHoldFor(${K(key('bob', NET2))})?.why`), 'moved');
  // Two entries for the same network (two nicks of the user), bob and erin encrypted on the
  // first: each asked once on the second; a third connection asks for itself.
  const nets = [{ config: { id: NET, server: 'irc.example.net' }, connected: true }, { config: { id: NET2, server: 'irc.example.net' }, connected: true },
    { config: { id: NET3, server: 'irc.example.net' }, connected: true }];
  const g = answering(engine('alice', { networks: nets }), 'plain');
  encryptedBob(g); encryptedBob(g, NET, 'erin');
  for (const line of ['one', 'two']) assert.ok((await g.type('bob', line, NET2)).plain);
  assert.equal(g.asked.length, 1);
  assert.ok((await g.type('erin', 'hi', NET2)).plain);
  assert.equal(g.asked.length, 2);
  assert.ok((await g.type('carol', 'hi', NET2)).plain);
  assert.equal(g.asked.length, 2);
  // bob here (NET2) is now "not encrypted": that is no reason to hold bob anywhere else, but
  // the encrypted chat on NET still is.
  assert.ok((await g.type('bob', 'three', NET3)).plain);
  assert.equal(g.asked.length, 3);
  assert.deepEqual(g.asked.map(a => a.from), [key('bob'), key('erin'), key('bob')]);
});

// The keyring reply of a non-interactive boot (the recovery code was not entered).
async function lockedBoot(f, kr) {
  f.context.__kr = { blob: 'e2k3.x', migrated: true, has_identity: true, needs_legacy: false, peers: [], channels: [], ...kr };
  f.run(`_e2eReq = async (msg, type) => type === 'e2e_keyring' ? __kr : null;
    _e2eOpenKeys = async () => null; _e2eKringValid = () => true;`);
  await f.run('_e2eBoot(null)');
  await settle();
  assert.equal(f.run('E2E.keyReady'), false);
}
test('FB2-9-3 (round 2): while locked the answer is remembered on this browser; /encrypt off answers it too', async () => {
  const storage = new Map([['cryptirc_e2e_hint_alice', K({ dm: [], ch: [], pd: [key('bob')], px: [], ao: true })]]);
  const f = answering(engine('alice', { locked: true, storage, networks: LYING(), policy: { enabled: false } }), 'plain');
  await lockedBoot(f);
  assert.equal(f.run(`_e2eHoldFor(${K(key('bob', NET2))})?.why`), 'moved');
  let out = await f.type('bob', 'hi bob', NET2);
  assert.equal(f.asked.length, 1);
  assert.ok(out.plain, 'answered: sent normally (the account keeps encryption off)');
  assert.deepEqual(f.clearLines(), ['PRIVMSG bob :hi bob']);
  // A reload of this browser: remembered.
  const g = answering(engine('alice', { locked: true, storage, networks: LYING(), policy: { enabled: false } }), 'cancel');
  await lockedBoot(g);
  assert.equal(g.run(`_e2eHoldFor(${K(key('bob', NET2))})`), null);
  assert.ok((await g.type('bob', 'again', NET2)).plain);
  assert.equal(g.asked.length, 0);
  // /encrypt off for erin on this connection, while locked: the same answer.
  g.storage.set('cryptirc_e2e_hint_alice', K({ dm: [], ch: [], pd: [key('bob'), key('erin')], px: [], ao: true }));
  assert.equal(g.run(`_e2eHoldFor(${K(key('erin', NET2))})?.why`), 'moved');
  await g.run(`handleEncryptCommand(['off', 'erin'], ${K(NET2)}, 'erin')`);
  assert.equal(g.run(`_e2eHoldFor(${K(key('erin', NET2))})`), null);
  assert.ok((await g.type('erin', 'hi erin', NET2)).plain);
  assert.equal(g.asked.length, 0);
});
