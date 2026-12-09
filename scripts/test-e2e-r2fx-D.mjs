// R2FX-D: three issues found by the live suites (LIVE-R2-REPORT "Suspected product bugs").
//  1. an ordinary DM to the user whose nick is literally "status" was never sent;
//  2. a reply held while the encryption settings loaded needed a second Send;
//  3. a contact who turned encryption off got an automatic visible "setup" notice.
// Loads static/e2e.js (and the parts of static/app.js these touch) into a vm; no servers.
// Usage: node scripts/test-e2e-r2fx-D.mjs   (E2E_JS=… APP_JS=… run it against other copies)
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import vm from 'node:vm';

const engine = readFileSync(process.env.E2E_JS || new URL('../static/e2e.js', import.meta.url), 'utf8');
const app = readFileSync(process.env.APP_JS || new URL('../static/app.js', import.meta.url), 'utf8');
const NET = '0f7e3c1a-1111-4222-8333-944455556666';
const key = nick => `@${NET}:${nick}`;
const K = JSON.stringify;
const ALIAS = '​status';
const tick = async (until, n = 200) => { for (let i = 0; i < n && !until(); i++) await new Promise(r => setImmediate(r)); };

// A top-level function of app.js, by name ('' when this copy has none).
function appFunction(name) {
  const start = app.search(new RegExp(`^(?:async )?function ${name}\\(`, 'm'));
  if (start < 0) return '';
  let depth = 0, i = app.indexOf('{', start);
  for (; i < app.length; i++) {
    if (app[i] === '{') depth++;
    else if (app[i] === '}' && --depth === 0) break;
  }
  return app.slice(start, i + 1);
}
// app.js's "status" nick alias block (the window name and the e2e.js shims).
function statusShims() {
  const from = app.indexOf("const _STATUS_NICK_Q='\\u200bstatus';");
  const to = app.indexOf("document.addEventListener('DOMContentLoaded',_installStatusNickE2eShims);");
  assert.ok(from > 0 && to > from, 'the shim block is in app.js');
  return app.slice(from, to);
}

function fixture({ state = { v: 1, seq: 3, idfp: 'x', trust: {}, ch: {}, dm: {} },
  policy = { enabled: true, asked: true, explicit: [], plain: [] }, active = null } = {}) {
  const store = new Map();
  const notices = [], sends = [], frames = [], toasts = [];
  const elements = new Map();
  const element = id => {
    if (!elements.has(id)) {
      const classes = new Set();
      elements.set(id, { id, value: '', textContent: '', hidden: true,
        classList: { add: c => classes.add(c), remove: c => classes.delete(c), contains: c => classes.has(c) } });
    }
    return elements.get(id);
  };
  const localStorage = { getItem: k => store.has(k) ? store.get(k) : null, setItem: (k, v) => store.set(k, String(v)), removeItem: k => store.delete(k) };
  const context = vm.createContext({
    TextEncoder, TextDecoder, atob, btoa, localStorage, console, crypto: globalThis.crypto, performance,
    currentUser: 'alice', sessionToken: 't1', setTimeout: () => 0, clearTimeout: () => {},
    _isServiceNick: () => false, getNick: () => 'alice', active,
    networks: [{ config: { id: NET }, connected: true }], buffers: {},
    getBuf: (c, t) => (context.buffers[`${c}/${String(t).toLowerCase()}`] ||= []),
    wsend: frame => { sends.push(frame); return true; },
    sysMsg: (cid, target, text, kind, extras) => { notices.push({ cid, target, text, extras }); context.getBuf(cid, target).push({ text, ...(extras || {}) }); },
    showToast: text => { toasts.push(text); }, updateE2EIndicator: () => {},
    isIgnored: () => false, getPmSettings: () => ({ enabled: false }), isPmAllowedFor: () => true,
    document: { getElementById: element, querySelectorAll: () => [] },
    bk: (c, t) => `${c}/${String(t).toLowerCase()}`, encryptionDeviceLocked: () => false,
  });
  context.window = context;
  const run = code => vm.runInContext(code, context);
  run(engine);
  run(statusShims());   // app.js's _dmTarget / _e2eRealTarget (the shims are installed by the tests that need them)
  context.__state = state;
  run(`E2E.state = __state; E2E.keyReady = true; E2E.identityReady = true; E2E._bootPhase = 'ready'; E2E._dmPolicyPending = null; E2E._krReceived = true;`);
  if (policy) { context.__ev = policy; run('e2eOnDmPolicy(__ev)'); }
  context.__frames = frames;
  run(`
    _e2eWs = async msg => { __frames.push(msg); return true; };
    e2ePrepareChatProbe = () => undefined;
    _e2eRefreshAccountState = async () => true;
    _wsReady = () => true;
    updateE2EIndicator = () => {};
  `);
  // Answers the next key lookup for `nick` the way the server does.
  const answer = async (nick, reason) => {
    await tick(() => frames.some(f => f.type === 'e2e_fetch_bundle' && f.username === nick && !f.answered));
    const frame = frames.find(f => f.type === 'e2e_fetch_bundle' && f.username === nick && !f.answered);
    assert.ok(frame, `a lookup for ${nick}`);
    frame.answered = true;
    context.__ev = { type: 'e2e_bundle_missing', conn_id: NET, req: frame.req, reason };
    await run('e2eHandleEvent(__ev)');
    return frame;
  };
  const event = async ev => { context.__ev = ev; await run('e2eHandleEvent(__ev)'); };
  return { run, notices, sends, frames, toasts, context, element, answer, event };
}

// ── 1. The user whose nick is literally "status" ───────────────────────────────────────
// Root cause: app.js keeps that user's query under an alias ("​status") and translates
// it to the real nick at the app.js → e2e.js boundary, but the plain-send approval checks
// (_e2ePlainApprovalValid, used by the composer's last check before queueing) were not
// translated. They computed the alias's chat key, which never equals the approval's, so the
// composer refused the line ("Encryption changed while preparing this message") and kept the
// draft: nothing sent, no block reason, on every Send.
test('1: an ordinary first DM to the user "status" passes the composer\'s last check', async () => {
  const f = fixture({ active: { conn_id: NET, target: ALIAS } });
  f.run(appFunction('_chatApprovalStillValid'));
  f.run('_installStatusNickE2eShims()');
  // As the composer: the view is the alias window, the send names the alias.
  f.context.__approval = { view: { conn_id: NET, target: ALIAS } };
  const out = f.run(`e2eEncryptOutgoing(${K(ALIAS)}, 'first message to named peer', ${K(NET)}, { auto: true, approval: __approval })`);
  const lookup = await f.answer('status', 'unsupported');   // CryptIRC asks nobody by itself
  assert.equal(lookup.wait_for_peer, false, 'no key request over IRC');
  assert.equal(await out, null, 'goes out as an ordinary message');
  const plain = f.context.__approval.plain;
  assert.ok(plain, 'with a plain-send approval');
  assert.equal(plain.key, key('status'), 'for the real nick\'s chat');
  assert.equal(f.run(`_e2ePlainApprovalValid(__approval.plain, ${K(NET)}, ${K(ALIAS)})`), true, 'the approval holds for the alias window');
  assert.equal(f.run(`_chatApprovalStillValid(__approval, ${K(NET)}, ${K(ALIAS)})`), true, 'so the composer queues it');
  assert.deepEqual(f.toasts, []);
  assert.ok(f.notices.some(n => n.target === ALIAS && /doesn't look for other CryptIRC users/.test(n.text)), 'the hint is in the named query');
});

test('1: the other target checks of the alias window answer for the real "status" chat', async () => {
  const f = fixture({ active: { conn_id: NET, target: ALIAS },
    policy: { enabled: true, asked: true, explicit: [key('status')], plain: [] } });
  f.run('_installStatusNickE2eShims()');
  assert.equal(f.run(`e2eExplicitPending('status', ${K(NET)})`), true);
  assert.equal(f.run(`e2eExplicitPending(${K(ALIAS)}, ${K(NET)})`), true, 'an encrypted-on-purpose chat is never sent in clear from the alias window');
  assert.equal(f.run(`_e2eTargetGated(${K(ALIAS)}, ${K(NET)})`), f.run(`_e2eTargetGated('status', ${K(NET)})`));
  // The real status window is untouched: a target "status" stays "status".
  assert.equal(f.run(`_e2eRealTarget('status')`), 'status');
  assert.equal(f.run(`_dmTarget('status')`), ALIAS);
});

// ── 2. A reply held while the encryption settings loaded ───────────────────────────────
function composer(f, draft = 'a reply while loading', target = 'olly') {
  f.run(`let _composerSendAttempt = null, _composerAutoReleased = null;
    const _COMPOSER_ENCRYPTION_WAIT_MS = 8000, _COMPOSER_SETTINGS_WAIT_MS = 30000;
    function _isDMTarget(t){return typeof t==='string' && t!=='status' && !/^[#&+!]/.test(t);}
    var __doSend = 0; function doSend(){ __doSend++; }`);
  for (const name of ['_clearComposerSendAttempt', '_composerSendCurrent', '_composerEncryptionReadiness',
    '_composerAutoReleasable', '_composerSignalReleasable', '_signalCheckNotSent', '_showComposerEncryptionStatus']) f.run(appFunction(name));
  f.element('msg-input').value = draft;
  f.context.active = { conn_id: NET, target };
  f.context.__attempt = { connId: NET, target, user: 'alice', token: 't1', draft };
  f.run('_composerSendAttempt = __attempt');
  return {
    // The composer's status poll while the settings load, then once they have.
    hold: () => f.run(`_showComposerEncryptionStatus(__attempt, 'checking')`),
    poll: () => f.run('_showComposerEncryptionStatus(__attempt, _composerEncryptionReadiness(__attempt))'),
    sent: () => f.run('__doSend'),
    status: () => f.element('composer-encryption-status-text').textContent,
  };
}

test('2: a held reply to an ordinary IRC user goes out by itself once the settings load', () => {
  const f = fixture();
  f.run('E2E._resyncPending = true');
  const c = composer(f);
  c.hold();
  assert.match(c.status(), /Checking encryption settings for olly/);
  c.poll();
  assert.equal(c.sent(), 0, 'not while the settings are loading');
  f.run('E2E._resyncPending = false; E2E._bootPhase = "loading"');
  c.poll();
  assert.equal(c.sent(), 0, 'not before the whole account\'s settings have loaded');
  f.run('E2E._bootPhase = "ready"');
  c.poll();
  assert.equal(c.sent(), 1, 'sent by itself, as pressing Send would');
  assert.equal(f.run('_composerSendAttempt'), null);
  // The same draft held again right away waits for Send (no loop).
  f.run('_composerSendAttempt = __attempt; __attempt.phase = "checking"');
  c.poll();
  assert.equal(c.sent(), 1);
  assert.match(c.status(), /Press Send to try again/);
});

test('2: a cold start (encryption keys still opening) also releases the reply once loaded', () => {
  const f = fixture();
  f.run('E2E.keyReady = false; E2E._krReceived = false; E2E._bootPhase = undefined');
  const c = composer(f, 'a reply after a cold start');
  c.hold();
  c.poll();
  assert.equal(c.sent(), 0, 'the server has not said yet which chats are encrypted');
  f.run('E2E._krReceived = true; E2E._bootPhase = "loading"');
  c.poll();
  assert.equal(c.sent(), 0, 'not while the remembered key is opened');
  assert.match(c.status(), /Checking encryption settings/);
  f.run('E2E.keyReady = true; E2E._bootPhase = "ready"');
  c.poll();
  assert.equal(c.sent(), 1);
});

test('2: never for a chat encrypted on purpose, a pinned contact, a session or a command', () => {
  const cases = {
    'encrypted on purpose': f => f.run(`e2eOnDmPolicy({ enabled: true, asked: true, explicit: [${K(key('olly'))}], plain: [] })`),
    'pinned identity': f => f.run(`E2E.trustStore[${K(key('olly'))}] = { fingerprint: 'a'.repeat(64) }`),
    'pinned in the account settings': f => f.run(`E2E.state.trust[${K(key('olly'))}] = { fp: 'a'.repeat(64) }`),
    'session saved on the server': f => f.run(`E2E._serverHints = { peers: [${K(key('olly'))}] }`),
    'key request running': f => f.run(`E2E._pendingOn = { [${K(key('olly'))}]: { t: Date.now(), done: () => {} } }`),
    'no account policy loaded': f => f.run('E2E.dmPolicy = null'),
  };
  for (const [name, setup] of Object.entries(cases)) {
    const f = fixture();
    const c = composer(f);
    c.hold();
    setup(f);
    c.poll();
    assert.equal(c.sent(), 0, name);
    assert.equal(f.run(`e2ePlainOnceSettled('olly', ${K(NET)})`), false, name);
  }
  const f = fixture();
  f.run(`E2E.dmSessions[${K(key('olly'))}] = { CKs: 1 }`);
  assert.equal(f.run(`e2ePlainOnceSettled('olly', ${K(NET)})`), false, 'a live session');
  const g = fixture();
  const c = composer(g, '/msg olly hi');
  c.hold(); c.poll();
  assert.equal(c.sent(), 0, 'a command is never re-run by itself');
  assert.match(c.status(), /Press Send to try again/);
  assert.equal(g.run(`e2ePlainOnceSettled('#chan', ${K(NET)})`), false, 'a channel');
});

test('2: the retired fast plain-reply path is gone (it needed the module\'s 794 answer)', () => {
  for (const name of ['_e2eTryPlainReply', 'e2eCanCheckPlainReply', 'e2eCheckPlainReply', 'e2ePlainReplyRecentlyChecked'])
    assert.equal(new RegExp(`function ${name}\\(`).test(engine), false, name);
  assert.doesNotMatch(engine, /noBridge/);
  assert.doesNotMatch(app, /e2eCanCheckPlainReply|e2ePlainReplyRecentlyChecked|e2eCheckPlainReply/);
});

// ── 3. A contact who turned encryption off ─────────────────────────────────────────────
test('3: no automatic setup notice; their CryptIRC is asked with the CTCP key request (prompt)', async () => {
  const k = key('erin');
  const f = fixture({ policy: { enabled: true, asked: true, explicit: [k], plain: [] } });
  f.run(`E2E.dmSessions[${K(k)}] = { CKs: 1, DHr: 1 }`);
  await f.event({ type: 'e2e_peer_plain', conn_id: NET, nick: 'erin' });
  await tick(() => f.sends.some(s => s.type === 'e2e_fetch_bundle'));
  assert.equal(f.sends.filter(s => s.type === 'e2e_send_help').length, 0, 'no visible notice');
  const asks = f.sends.filter(s => s.type === 'e2e_fetch_bundle');
  assert.equal(asks.length, 1, 'one explicit key request');
  assert.equal(asks[0].username, 'erin');
  assert.equal(asks[0].wait_for_peer, true, 'the request /encrypt on sends: their CryptIRC shows Turn on / Not now');
  assert.ok(f.notices.some(n => n.text === '🔐 Asked erin to turn on encryption for this chat.'));
  assert.equal(f.run(`_e2eFixGuide('peer', ${K(NET)}, 'erin').notify`), null, 'the fix guide sends nothing by itself');
  // Again soon: nothing more (and their side caps prompts too).
  await f.event({ type: 'e2e_peer_plain', conn_id: NET, nick: 'erin' });
  await tick(() => false, 30);
  assert.equal(f.sends.filter(s => s.type === 'e2e_fetch_bundle').length, 1, 'once per chat for a while');
  assert.equal(f.sends.filter(s => s.type === 'e2e_send_help').length, 0);
});

test('3: nobody else is asked: no session yet (the send asks), or a chat not encrypted on purpose', async () => {
  const k = key('fred');
  const f = fixture({ policy: { enabled: true, asked: true, explicit: [k], plain: [] } });
  await f.event({ type: 'e2e_peer_plain', conn_id: NET, nick: 'fred' });
  await tick(() => false, 30);
  assert.equal(f.sends.filter(s => s.type === 'e2e_fetch_bundle' || s.type === 'e2e_send_help').length, 0);
  const g = fixture();
  await g.event({ type: 'e2e_peer_plain', conn_id: NET, nick: 'gus' });
  await tick(() => false, 30);
  assert.equal(g.sends.filter(s => s.type === 'e2e_fetch_bundle' || s.type === 'e2e_send_help').length, 0);
  assert.ok(g.notices.some(n => /gus keeps encryption off, so your messages to gus are sent normally/.test(n.text)));
});
