// Second Fable E2E audit, area 9 (the send decision), fixer Q.
//   FB2-9-1  the hold of a chat encrypted on purpose (no session yet) needed the server's policy
//            event: a server that left it out got the next typed line in clear
//   FB2-9-2  /encrypt peer-off (and its pop-up) acted through a nick that is only followed to a
//            contact, and turned the contact's own chat off
//   FB2-9-3  an encrypted chat is known under the connection id the server assigns: the same
//            network under another id read "not encrypted"
//   FB2-9-4  before its first unlock, a new or signed-out browser sent private chats in clear on
//            the server's "automatic encryption is off" alone
//   FB2-9-5  an unsaved change to the DM policy was replayed at every later policy event and
//            overwrote newer opposite changes made on other devices
//   FB2-9-6  the hold of a nick whose followed link ended was deleted 7 days later
// No servers and no browser: static/e2e.js runs in node vm contexts; the "server" is a function
// that answers the page's frames, so it can lie.
// Usage: node scripts/test-e2e-fb2-Q.mjs [path/to/e2e.js]   (pass another revision's file to
// see what fails there)
import assert from 'node:assert/strict';
import { webcrypto } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import vm from 'node:vm';

const ENGINE = readFileSync(process.argv[2] || new URL('../static/e2e.js', import.meta.url), 'utf8');
const NET = '0f7e3c1a-1111-4222-8333-944455556666';
const NET2 = '0f7e3c1a-1111-4222-8333-944455556667';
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
    // (A save that reports success, as the real one does once stored: /encrypt peer-off waits for it.)
    e2eSaveState = () => { const p = Promise.resolve(true); E2E._stateSaving = p; p.then(() => { if (E2E._stateSaving === p) E2E._stateSaving = null; }); return p; };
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

// ═══ FB2-9-1: the "on purpose" hold without the server's policy event ═══════════════════════
test('FB2-9-1: /encrypt on <nick> with no keys yet holds the typed line also when the server sends no policy', async () => {
  for (const sealed of [{ x: 1, n: 1 }, { on: 0, x: 1, n: 3 }]) {
    const f = engine('alice', { policy: null });
    const k = key('erin');
    assert.equal(f.run('_e2eDmPolicy()'), null, 'this page got no e2e_dm_policy');
    f.context.__d = sealed;
    f.run(`E2E.state.dm[${K(k)}] = __d; e2eCheckOptOutSlot = async () => 'empty'`);
    const out = await f.type('erin', 'the door code is 4711');
    assert.ok(!out.plain, `${K(sealed)}: not sent in clear`);
    assert.equal(f.run(`e2eExplicitPending('erin', ${K(NET)})`), true, `${K(sealed)}: held (lock, queue, lists)`);
    assert.ok(out.blocked, `${K(sealed)}: held`);
    assert.deepEqual(f.clearLines(), []);
    // A file link or /notice (no typed message): the same hold.
    f.context.__t = 'https://files.example/x';
    assert.notEqual(await f.run(`e2eEncryptOutgoing('erin', __t, ${K(NET)}, {})`), null);
    // A list with that nick.
    assert.equal(f.run(`e2eTargetState('erin,carol', { conn_id: ${K(NET)} }).mode`), 'blocked');
  }
  // {x:1}: the typed message asked erin herself for keys (an explicit request waits for her).
  const f = engine('alice', { policy: null });
  f.run(`E2E.state.dm[${K(key('erin'))}] = { x: 1, n: 1 }`);
  await f.type('erin', 'hello');
  assert.ok(f.frames.some(x => x.type === 'e2e_fetch_bundle' && x.username === 'erin' && x.wait_for_peer === true));
});

test('FB2-9-1: a locked page with this device\'s "on purpose" record holds without a policy too; ordinary chats stay ordinary', async () => {
  const storage = new Map([['cryptirc_e2e_hint_alice', K({ dm: [], ch: [], pd: [], px: [key('erin')], ao: false })]]);
  const f = engine('alice', { locked: true, policy: null, storage });
  f.run('E2E._krReceived = true');
  assert.equal(f.run(`e2eExplicitPending('erin', ${K(NET)})`), true);
  assert.equal(f.run(`e2eExplicitPending('carol', ${K(NET)})`), false);
});

// ═══ FB2-9-2: /encrypt peer-off through a followed nick ═════════════════════════════════════
function followed() {
  const f = engine('alice');
  const kb = key('bob'), ke = key('erin');
  // bob's chat is encrypted (pinned identity); erin is followed to it by a NICK line only.
  f.run(`E2E.trustStore[${K(kb)}] = { fingerprint: 'fp-bob' }; E2E.state.dm[${K(kb)}] = { on: 1, n: 1 }; E2E.state.trust[${K(kb)}] = { fp: 'fp-bob' };`);
  assert.equal(f.run(`_e2eSetAlias(${K(ke)}, ${K(kb)})`), true);
  assert.equal(f.run(`_e2eDmKey('erin', ${K(NET)})`), kb, 'erin resolves to bob\'s chat');
  return { f, kb, ke };
}
test('FB2-9-2: /encrypt peer-off for a nick only followed to bob does not turn bob\'s chat off', async () => {
  const { f, kb } = followed();
  await f.run(`handleEncryptCommand(['peer-off', 'erin'], ${K(NET)}, 'erin')`);
  await settle();
  assert.equal(f.run(`E2E.state.dm[${K(kb)}].po`), undefined, 'bob\'s sealed chat has no "send normally"');
  assert.equal(f.policyFrames().length, 0, 'nothing sent to the server');
  assert.equal(f.run(`_e2eDmGated(${K(kb)})`), false);
  assert.ok(f.notices.some(n => /Nothing changed\. erin only seems to be bob.*\/encrypt peer-off bob.*\/encrypt off erin/.test(n.text)), 'it says why and what to do');
  // The event that leads there asks about erin and bob both, not "send normally" to erin.
  f.notices.length = 0;
  f.context.__pp = { conn_id: NET, nick: 'erin', explicit: false, session: false };
  await f.run(`_e2eHandlePeerPlain(__pp, ${K(NET)}, 'erin')`);
  const fix = f.notices.find(n => n.extras?.e2eFixCode);
  assert.ok(fix, 'a How to fix line');
  assert.equal(fix.extras.e2eFixCode, 'followed-off');
  const guide = f.run(`_e2eFixGuide('followed-off', ${K(NET)}, 'erin')`);
  assert.ok(guide.you.some(y => y.cmd === '/encrypt off erin'));
  assert.ok(!guide.you.some(y => /peer-off erin/.test(y.cmd || '')));
  // /encrypt off erin then releases erin only.
  await f.run(`handleEncryptCommand(['off', 'erin'], ${K(NET)}, 'erin')`);
  await settle();
  assert.equal(f.run(`E2E.state.dm[${K(kb)}].po`), undefined);
  assert.equal(f.run(`E2E.state.dm[${K(kb)}].on`), 1, 'bob\'s chat stays encrypted');
});
test('FB2-9-2: a proven link (a message opened with bob\'s keys) still takes /encrypt peer-off', async () => {
  const { f, kb, ke } = followed();
  f.run(`_e2eLinkProven(${K(ke)}, ${K(kb)})`);
  await f.run(`handleEncryptCommand(['peer-off', 'erin'], ${K(NET)}, 'erin')`);
  await settle();
  assert.equal(f.run(`E2E.state.dm[${K(kb)}].po`), 1);
});

// ═══ FB2-9-3: the same network under another connection id ═══════════════════════════════════
test('FB2-9-3: bob\'s encrypted chat under a connection id the server no longer lists holds bob on the new id', async () => {
  const f = engine('alice', { networks: [{ config: { id: NET2, server: 'irc.example.net' }, connected: true }] });
  const old = key('bob', NET);
  f.run(`E2E.trustStore[${K(old)}] = { fingerprint: 'fp-bob' }; E2E.state.dm[${K(old)}] = { on: 1, n: 1 }; E2E.state.trust[${K(old)}] = { fp: 'fp-bob' };`);
  const out = await f.type('bob', 'the door code is 4711', NET2);
  assert.ok(!out.plain, 'not sent in clear');
  assert.deepEqual(f.clearLines(), []);
  assert.equal(f.run(`_e2eHoldFor(${K(key('bob', NET2))})?.why`), 'moved');
  assert.equal(f.run(`e2eExplicitPending('bob', ${K(NET2)})`), true, 'closed lock, queue and lists hold');
  // It asked bob for keys (a new session needs the same identity as the old chat).
  assert.ok(f.frames.some(x => x.type === 'e2e_fetch_bundle' && x.username === 'bob' && x.conn_id === NET2 && x.wait_for_peer === true));
  // Another nick on that network is an ordinary chat.
  assert.equal(f.run(`_e2eHoldFor(${K(key('carol', NET2))})`), null);
  // The user's own decision for that nick releases it.
  f.run(`E2E.state.dm[${K(key('bob', NET2))}] = { on: 0, n: 1 }`);
  assert.equal(f.run(`_e2eHoldFor(${K(key('bob', NET2))})`), null);
});
// (Round 2, FB2-9-3 left open by the server's names: these used to read "does not hold". The
// browser can't check which network an entry reaches, so any other entry holds now; the user
// answers once per nick there, see scripts/test-e2e-fb2-Q2.mjs.)
test('FB2-9-3: a removed network this browser knew as another server, and bouncer entries for other networks, hold too (round 2)', () => {
  const OTHER = '0f7e3c1a-1111-4222-8333-944455556668';
  const storage = new Map();
  // This browser saw the old entry: it was irc.old.example.
  const f = engine('alice', { storage, networks: [{ config: { id: NET, server: 'irc.old.example' }, connected: true },
    { config: { id: NET2, server: 'irc.example.net' }, connected: true }] });
  f.run(`E2E.state.dm[${K(key('bob', NET))}] = { on: 1, n: 1 }`);
  assert.equal(f.run(`_e2eHoldFor(${K(key('bob', NET2))})?.why`), 'moved');
  f.run(`networks.splice(0, 1)`);   // removed
  assert.equal(f.run(`_e2eHoldFor(${K(key('bob', NET2))})?.why`), 'moved', 'another server name: the user decides');
  // A bouncer: one host, one entry per upstream network.
  const g = engine('alice', { networks: [{ config: { id: NET, server: 'znc.example.org' }, network_name: 'NetA', connected: true },
    { config: { id: NET2, server: 'znc.example.org' }, network_name: 'NetB', connected: true }] });
  g.run(`E2E.state.dm[${K(key('bob', NET))}] = { on: 1, n: 1 }`);
  assert.equal(g.run(`_e2eHoldFor(${K(key('bob', NET2))})?.why`), 'moved');
  // Re-added under the same server name after the browser had seen it: held.
  const h = engine('alice', { networks: [{ config: { id: NET, server: 'irc.example.net' }, connected: true }] });
  h.run(`E2E.state.dm[${K(key('bob', NET))}] = { on: 1, n: 1 }`);
  h.run(`_e2eHoldFor(${K(key('carol', NET))})`);   // (the page records what it sees)
  h.run(`networks.splice(0, 1, { config: { id: ${K(NET2)}, server: 'irc.example.net' }, connected: true })`);
  assert.equal(h.run(`_e2eHoldFor(${K(key('bob', NET2))})?.why`), 'moved');
  void OTHER;
});
test('FB2-9-3: the same server listed twice holds too; another network that is still listed too (round 2)', () => {
  const f = engine('alice', { networks: [{ config: { id: NET, server: 'irc.example.net' }, connected: true },
    { config: { id: NET2, server: 'IRC.example.net' }, connected: true }] });
  f.run(`E2E.state.dm[${K(key('bob', NET))}] = { on: 1, n: 1 }`);
  assert.equal(f.run(`_e2eHoldFor(${K(key('bob', NET2))})?.why`), 'moved');
  const g = engine('alice', { networks: [{ config: { id: NET, server: 'irc.example.net' }, connected: true },
    { config: { id: NET2, server: 'irc.other.example' }, connected: true }] });
  g.run(`E2E.state.dm[${K(key('bob', NET))}] = { on: 1, n: 1 }`);
  assert.equal(g.run(`_e2eHoldFor(${K(key('bob', NET2))})?.why`), 'moved', 'the server names the networks: the user decides');
  // A chat turned off there is no reason to hold.
  const h = engine('alice', { networks: [{ config: { id: NET2, server: 'irc.example.net' }, connected: true }] });
  h.run(`E2E.state.dm[${K(key('bob', NET))}] = { on: 0, n: 2 }`);
  assert.equal(h.run(`_e2eHoldFor(${K(key('bob', NET2))})`), null);
});

// ═══ FB2-9-4: a new or signed-out browser before its first unlock ════════════════════════════
// The keyring reply of a non-interactive boot (the recovery code was not entered).
async function lockedBoot(f, kr) {
  f.context.__kr = { blob: 'e2k3.x', migrated: true, has_identity: true, needs_legacy: false, peers: [], channels: [], ...kr };
  f.run(`_e2eReq = async (msg, type) => type === 'e2e_keyring' ? __kr : null;
    _e2eOpenKeys = async () => null; _e2eKringValid = () => true;`);
  await f.run('_e2eBoot(null)');
  await settle();
  assert.equal(f.run('E2E.keyReady'), false);
  assert.equal(f.run('E2E._krReceived'), true);
}
test('FB2-9-4: a chat the account keeps encrypted against "automatic encryption off" is held on a new browser before its unlock', async () => {
  const f = engine('alice', { locked: true, policy: { enabled: false, explicit: [], plain: [] } });
  // Before the server said which chats are encrypted: nothing goes out (also not where the
  // policy says "off").
  let out = await f.type('bob', 'typed right after the page loaded');
  assert.ok(!out.plain, 'not sent before the keyring reply');
  // The server's keyring reply lists bob (the account's unlocked browser reported him).
  await lockedBoot(f, { guard_peers: [key('bob')] });
  out = await f.type('bob', 'the door code is 4711');
  assert.ok(!out.plain, 'bob: not sent in clear');
  assert.ok(out.blocked);
  assert.match(out.reason, /locked|[Uu]nlock/);
  // A chat nothing marks as encrypted follows the server's "off", and says so once.
  out = await f.type('carol', 'hi carol');
  assert.ok(out.plain, 'carol: an ordinary chat');
  assert.equal(f.notices.filter(n => n.target === 'carol' && /This browser has not unlocked encryption yet, so it follows your server's settings/.test(n.text)).length, 1);
  await f.type('carol', 'again');
  assert.equal(f.notices.filter(n => n.target === 'carol' && /has not unlocked encryption yet/.test(n.text)).length, 1, 'once');
  assert.deepEqual(f.clearLines(), ['PRIVMSG carol :hi carol', 'PRIVMSG carol :again']);
});
test('FB2-9-4: an account that never used encryption chats in clear on a new browser without unlocking or notices', async () => {
  const f = engine('alice', { locked: true, policy: { enabled: null, asked: true, explicit: [], plain: [] } });
  await lockedBoot(f, { blob: '', has_identity: false });
  const out = await f.type('carol', 'hi carol');
  assert.ok(out.plain);
  assert.equal(f.notices.filter(n => /has not unlocked encryption yet/.test(n.text)).length, 0);
  // With the vault locked (no keyring reply can come), as before.
  const g = engine('alice', { locked: true, policy: { enabled: null, asked: true, explicit: [], plain: [] } });
  g.run('E2E._vaultUp = false');
  assert.ok((await g.type('carol', 'hi')).plain);
});
test('FB2-9-4: a browser with its own record still follows its record; the server\'s list only adds holds', async () => {
  const storage = new Map([['cryptirc_e2e_hint_alice', K({ dm: [], ch: [], pd: [key('dave')], px: [], ao: false })]]);
  const f = engine('alice', { locked: true, storage, policy: { enabled: false, explicit: [], plain: [] } });
  // Before the keyring reply: its own record decides (as before).
  assert.equal(f.run(`_e2eDmGated(${K(key('carol'))})`), true);
  assert.equal(f.run(`_e2eDmGated(${K(key('dave'))})`), false);
  await lockedBoot(f, { guard_peers: [key('bob')] });
  assert.equal(f.run(`_e2eDmGated(${K(key('bob'))})`), false, 'bob: held by the server\'s list');
  assert.equal(f.run(`e2eTargetState('bob', { conn_id: ${K(NET)} }).mode`), 'blocked');
  // No notice on a browser that has its own record.
  await f.type('carol', 'hi');
  assert.equal(f.notices.filter(n => /has not unlocked encryption yet/.test(n.text)).length, 0);
  // Unlocked, the sealed settings decide (the server's list is not read).
  f.run(`E2E.keyReady = true; E2E.identityReady = true; E2E._bootPhase = 'ready'; E2E.state = { v: 1, seq: 1, idfp: 'own', trust: {}, ch: {}, dm: {} }`);
  assert.equal(f.run(`_e2eDmGated(${K(key('bob'))})`), true);
});

// ═══ FB2-9-5: an unsaved DM-policy change and newer changes elsewhere ═════════════════════════
test('FB2-9-5: the one-time question\'s "off" that was not saved does not overwrite "on" chosen on another device since', async () => {
  const f = engine('alice', { policy: { enabled: null, asked: false } });
  f.run('e2eSetDmPolicy({ asked: true, enabled: false }); E2E._dmPolicyPending.sent = false');   // the connection dropped
  f.frames.length = 0;
  // Reconnected: the desktop turned encryption on meanwhile.
  f.policy({ enabled: true, asked: true });
  assert.equal(f.policyFrames().filter(x => x.enabled === false).length, 0, 'the old "off" is not sent again');
  assert.equal(f.run('E2E.dmPolicy.enabled'), true);
  assert.equal(f.run('E2E._dmPolicyPending?.change.enabled'), undefined, 'only "asked" may still be sent');
  assert.ok(JSON.parse(f.run('JSON.stringify(E2E._sysQueue || [])')).some(n => /decided differently on another device since/.test(n.text)), 'the page says so');
});
test('FB2-9-5: an unsaved change nobody else touched is still sent again when the connection is back', async () => {
  const f = engine('alice', { policy: { enabled: true } });
  f.run('e2eSetDmPolicy({ enabled: false, asked: true }); E2E._dmPolicyPending.sent = false');
  f.frames.length = 0;
  f.policy({ enabled: true });
  assert.equal(f.policyFrames().filter(x => x.enabled === false).length, 1, 'sent again');
  assert.equal(f.run('E2E.dmPolicy.enabled'), false, 'and in force meanwhile');
});
test('FB2-9-5: this page\'s own earlier value, saved and echoed, is the base of its newer unsaved change', async () => {
  const f = engine('alice', { policy: { enabled: true } });
  f.run('e2eSetDmPolicy({ enabled: false }); e2eSetDmPolicy({ enabled: true })');   // off, then on again
  f.policy({ enabled: false });   // the server saved "off" and says so on the same connection
  f.run('E2E._dmPolicyPending.sent = false');   // then the connection dropped
  f.frames.length = 0;
  f.policy({ enabled: false });   // reconnected
  assert.equal(f.policyFrames().filter(x => x.enabled === true).length, 1, 'the newer "on" is sent again');
  assert.equal(f.run('E2E.dmPolicy.enabled'), true);
});
test('FB2-9-5: an unsaved /encrypt off does not take out an /encrypt on made later on another device', async () => {
  const f = engine('alice', { policy: { enabled: false, explicit: [key('bob')] } });
  f.run(`E2E.state.dm[${K(key('bob'))}] = { on: 0, n: 5 }`);
  f.run(`e2eSetDmPolicy({ explicit_remove: [${K(key('bob'))}] }); e2eSetDmPolicy({ off_add: [${K(key('bob'))}] }); E2E._dmPolicyPending.sent = false`);
  // The other device's /encrypt on bob arrives in the sealed settings (newer version, `x`).
  f.run(`E2E.state.dm[${K(key('bob'))}] = { on: 0, x: 1, n: 7 }`);
  f.frames.length = 0;
  f.policy({ enabled: false, explicit: [key('bob')] });
  assert.equal(f.policyFrames().filter(x => (x.explicit_remove || []).length || (x.off_add || []).length).length, 0);
  assert.ok(f.run(`E2E.dmPolicy.explicit`).includes(key('bob')));
});
test('FB2-9-5: a sealed "on purpose" mark that the server\'s list lacks is put back', async () => {
  const f = engine('alice', { policy: { enabled: false, explicit: [] } });
  f.run(`E2E.state.dm[${K(key('bob'))}] = { on: 1, x: 1, n: 2 }; E2E.state.dm[${K(key('carol'))}] = { on: 1, n: 2 }`);
  f.frames.length = 0;
  f.policy({ enabled: false, explicit: [] });
  assert.equal(f.policyFrames().length, 0, 'not at once: the other devices\' settings may still be on the way');
  await new Promise(r => setTimeout(r, 80));
  const sent = f.policyFrames();
  assert.equal(sent.length, 1);
  assert.deepEqual([...sent[0].explicit_add], [key('bob')]);
  f.frames.length = 0;
  f.policy({ enabled: false, explicit: [key('bob')] });
  f.policy({ enabled: false, explicit: [] });
  await new Promise(r => setTimeout(r, 80));
  assert.equal(f.policyFrames().length, 0, 'once per page');
  // Another device's /encrypt off that reached the settings by then is not undone.
  const g = engine('alice', { policy: { enabled: false, explicit: [key('bob')] } });
  g.run(`E2E.state.dm[${K(key('bob'))}] = { on: 1, x: 1, n: 2 }`);
  g.frames.length = 0;
  g.policy({ enabled: false, explicit: [] });   // the policy change arrives first …
  g.run(`E2E.state.dm[${K(key('bob'))}] = { on: 0, n: 3 }`);   // … the settings a moment later
  await new Promise(r => setTimeout(r, 80));
  assert.equal(g.policyFrames().length, 0);
});

// ═══ FB2-9-6: ended holds are not deleted after 7 days ════════════════════════════════════════
test('FB2-9-6: the hold of a nick whose followed link ended stays when the contact renames again a week later', () => {
  const f = engine('alice');
  const kb = key('bob'), away = key('bob_away'), afk = key('bob|afk');
  f.run(`E2E.trustStore[${K(kb)}] = { fingerprint: 'fp-bob' }; E2E.state.dm[${K(kb)}] = { on: 1, n: 1 }`);
  assert.equal(f.run(`_e2eSetAlias(${K(away)}, ${K(kb)})`), true);
  f.run(`_e2eEndAlias(${K(away)})`);
  assert.equal(f.run(`_e2eHoldFor(${K(away)})?.why`), 'unlinked');
  // Eight days later bob renames to another nick.
  f.run(`_e2eAliasMap()[${K(away)}].e = Date.now() - 8 * 24 * 3600 * 1000`);
  assert.equal(f.run(`_e2eSetAlias(${K(afk)}, ${K(kb)})`), true);
  assert.equal(f.run(`_e2eHoldFor(${K(away)})?.why`), 'unlinked', 'bob_away is still held');
  // Ended or expired records no longer count as followed nicks: 4 new ones still fit.
  for (const n of ['b1', 'b2', 'b3']) assert.equal(f.run(`_e2eSetAlias(${K(key(n))}, ${K(kb)})`), true, n);
  assert.equal(f.run(`_e2eSetAlias(${K(key('b4'))}, ${K(kb)})`), false, 'the fifth followed nick is held instead');
});
