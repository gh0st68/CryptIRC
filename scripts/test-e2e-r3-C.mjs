// R3-C, issue 1: the first message after a page reload was held ("🔒 Message not sent —
// Checking the saved Signal session with <nick> — message held. Try again when encryption is
// ready.") while "/encrypt on <nick>" read the saved session, and needed a second Send right
// after "Session with <nick> already active". Now the composer waits for that check and sends
// the held message by itself once it confirms the session (through the normal send path, once,
// never in clear); a failed check keeps today's line. A reaction or a file link made during
// the check waits for it too.
// Loads static/e2e.js and the composer functions of static/app.js into a vm; no servers.
// Usage: node scripts/test-e2e-r3-C.mjs   (E2E_JS=… APP_JS=… run it against other copies)
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import vm from 'node:vm';

const engine = readFileSync(process.env.E2E_JS || new URL('../static/e2e.js', import.meta.url), 'utf8');
const app = readFileSync(process.env.APP_JS || new URL('../static/app.js', import.meta.url), 'utf8');
const NET = '0f7e3c1a-1111-4222-8333-944455556666';
const key = nick => `@${NET}:${nick}`;
const K = JSON.stringify;
const HELD = 'Checking the saved Signal session with bob — message held. Try again when encryption is ready.';
const HELD_FIRST = 'Checking the saved Signal session with bob — message held.';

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
function statusShims() {
  const from = app.indexOf("const _STATUS_NICK_Q='\\u200bstatus';");
  const to = app.indexOf("document.addEventListener('DOMContentLoaded',_installStatusNickE2eShims);");
  assert.ok(from > 0 && to > from, 'the shim block is in app.js');
  return app.slice(from, to);
}

// An account with an encrypted chat with bob (a usable session bound to bob's pinned identity),
// after a reload, with "/encrypt on bob" checking the saved session.
function fixture({ draft = 'first message after the reload', target = 'bob' } = {}) {
  const store = new Map();
  const notices = [], toasts = [], elements = new Map(), timers = [];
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
    currentUser: 'alice', sessionToken: 't1', setTimeout: (fn, ms) => { timers.push({ fn, ms }); return timers.length; }, clearTimeout: () => {},
    _isServiceNick: () => false, getNick: () => 'alice', active: { conn_id: NET, target },
    networks: [{ config: { id: NET }, connected: true }], buffers: {},
    getBuf: (c, t) => (context.buffers[`${c}/${String(t).toLowerCase()}`] ||= []),
    wsend: () => true,
    sysMsg: (cid, t, text) => { notices.push({ cid, target: t, text }); },
    showToast: text => { toasts.push(text); }, updateE2EIndicator: () => {},
    document: { getElementById: element, querySelectorAll: () => [] },
    bk: (c, t) => `${c}/${String(t).toLowerCase()}`, encryptionDeviceLocked: () => false,
  });
  context.window = context;
  const run = code => vm.runInContext(code, context);
  run(engine);
  run(statusShims());
  const k = key('bob');
  context.__state = { v: 1, seq: 3, idfp: 'x', trust: {}, ch: {}, dm: { [k]: { on: 1, n: 1 } } };
  run(`E2E.state = __state; E2E.keyReady = true; E2E.identityReady = true; E2E._bootPhase = 'ready'; E2E._dmPolicyPending = null; E2E._krReceived = true;
    e2eOnDmPolicy({ enabled: true, asked: true, explicit: [${K(k)}], plain: [] });
    E2E.trustStore[${K(k)}] = { fingerprint: 'a'.repeat(64) };
    E2E.dmSessions[${K(k)}] = { CKs: 1, DHr: 1, connId: ${K(NET)}, startEph: 'e1' };
    _e2eSessPinMismatch = () => false;   // the session is bound to the pinned identity
    _e2eWs = async () => true; e2ePrepareChatProbe = () => undefined; _wsReady = () => true;
    // "/encrypt on bob" is reading the saved session (its preflight entry).
    E2E._pendingOn = { [${K(k)}]: { t: Date.now(), nick: 'bob', target: 'bob', cid: ${K(NET)}, checking: true, req: Symbol() } };`);
  // The composer (app.js), with doSend counted instead of re-running the send.
  run(`let _composerSendAttempt = null, _composerAutoReleased = null;
    const _COMPOSER_ENCRYPTION_WAIT_MS = 8000, _COMPOSER_SETTINGS_WAIT_MS = 30000;
    function _isDMTarget(t){return typeof t==='string' && t!=='status' && !/^[#&+!]/.test(t);}
    function _sameConv(a,b){return String(a).toLowerCase()===String(b).toLowerCase();}
    var __doSend = 0, _sendLock = false; function doSend(){ __doSend++; }`);
  for (const name of ['_sameConvAt', '_e2eBlocked', '_e2eBlockedWarn', '_notSentFirst', '_notSentNotice', '_clearComposerSendAttempt', '_composerSendCurrent',
    '_composerEncryptionReadiness', '_composerAutoReleasable', '_composerSignalReleasable', '_signalCheckNotSent',
    '_showComposerEncryptionStatus']) run(appFunction(name));
  element('msg-input').value = draft;
  context.__attempt = { connId: NET, target, user: 'alice', token: 't1', draft };
  context.__holds = [];
  context.__approval = { view: { conn_id: NET, target }, composer: context.__attempt,
    holdSignal: (cid, t) => context.__holds.push([cid, t]) };
  run('_composerSendAttempt = __attempt');
  return {
    run, notices, toasts, context, element, k, timers,
    // The send, as the composer makes it (e2e.js's answer, then app.js's handling of it).
    send: async (text = draft) => {
      context.__text = text;
      const w = await run(`e2eEncryptOutgoing(${K(target)}, __text, ${K(NET)}, { auto: true, approval: __approval })`);
      context.__w = w;
      run(`_e2eBlockedWarn(__w, __approval.view, 'alice', __attempt)`);
      return w;
    },
    // The composer's status poll (its 200 ms timer).
    poll: () => run('_showComposerEncryptionStatus(__attempt, _composerSendCurrent(__attempt) ? _composerEncryptionReadiness(__attempt) : null)'),
    checkEnds: () => run(`delete E2E._pendingOn[${K(k)}]`),
    sent: () => run('__doSend'),
    status: () => element('composer-encryption-status-text').textContent,
    notSent: () => notices.filter(n => n.text.startsWith('🔒 Not sent.')),
  };
}

test('1: a message sent while "/encrypt on" checks the saved session goes out by itself once the check confirms it', async () => {
  const f = fixture();
  const w = await f.send();
  assert.equal(w?.e2eBlocked, true, 'held while the check runs (not encrypted with a session being checked)');
  assert.equal(w.readiness, 'signal-check', 'held as a short check the composer waits for');
  assert.deepEqual(f.context.__holds, [[NET, 'bob']], 'the draft keeps its encryption requirement (never sent in clear)');
  assert.deepEqual(f.notSent(), [], 'no "Message not sent" line while it waits');
  assert.deepEqual(f.toasts, []);
  assert.match(f.status(), /Checking the saved Signal session with bob/);
  f.poll(); f.poll();
  assert.equal(f.sent(), 0, 'not while the check runs');
  f.checkEnds();   // "🔐 Session with bob already active"
  assert.equal(f.run(`e2eSignalOnceSettled('bob', ${K(NET)})`), true);
  f.run('_sendLock = true');   // a press still finishing: released right after it
  f.poll();
  assert.equal(f.sent(), 0);
  f.run('_sendLock = false');
  f.timers.at(-1).fn();
  assert.equal(f.sent(), 1, 'sent by itself, as pressing Send would (the send repeats every check)');
  f.poll();
  assert.equal(f.sent(), 1, 'sent by itself, as pressing Send would (the send repeats every check)');
  assert.equal(f.run('_composerSendAttempt'), null);
  f.poll(); f.poll();
  assert.equal(f.sent(), 1, 'exactly once');
  assert.deepEqual(f.notSent(), [], 'no "Message not sent" line at all');
});

test('1: /me is released the same way; /msg and other commands are not re-run by themselves', async () => {
  const f = fixture({ draft: '/me waves' });
  await f.send('\x01ACTION waves\x01');
  f.checkEnds(); f.poll();
  assert.equal(f.sent(), 1, '/me');
  const g = fixture({ draft: '/msg bob hi' });
  await g.send('hi');
  g.checkEnds(); g.poll();
  assert.equal(g.sent(), 0, '/msg');
  assert.equal(g.notSent().length, 1, 'today\'s line instead');
});

test('1: a check that does not confirm the session keeps today\'s behaviour and wording', async () => {
  const cases = {
    'a key request started instead (no usable session)': f => f.run(`E2E._pendingOn[${K(f.k)}] = { t: Date.now(), nick: 'bob', cid: ${K(NET)}, req: 'r1' }`),
    'no session': f => f.run(`delete E2E._pendingOn[${K(f.k)}]; delete E2E.dmSessions[${K(f.k)}]`),
    'session bound to another identity': f => f.run(`delete E2E._pendingOn[${K(f.k)}]; _e2eSessPinMismatch = () => true`),
    'identity changed': f => f.run(`delete E2E._pendingOn[${K(f.k)}]; E2E.trustStore[${K(f.k)}].keyChanged = true`),
    'turned off meanwhile (would be plain IRC now)': f => f.run(`delete E2E._pendingOn[${K(f.k)}]; e2eOnDmPolicy({ enabled: false, asked: true, explicit: [], plain: [] }); E2E.state.dm[${K(f.k)}] = { on: 0, n: 2 }; delete E2E.dmSessions[${K(f.k)}]`),
  };
  for (const [name, setup] of Object.entries(cases)) {
    const f = fixture();
    await f.send();
    setup(f);
    f.poll();
    assert.equal(f.sent(), 0, name);
    assert.deepEqual(f.notSent().map(n => n.text), ['🔒 Not sent. ' + HELD_FIRST], name + ': today\'s line (its first sentence; the rest under Details)');
    assert.deepEqual(f.toasts, [], name + ': no toast as well (the chat line is the one place it is said)');
    assert.equal(f.element('msg-input').value, 'first message after the reload', name + ': the draft stays');
    f.poll();
    assert.equal(f.notSent().length, 1, name + ': once');
  }
  // The check takes too long: the same line after the composer's wait (30 s).
  const f = fixture();
  await f.send();
  f.run('__attempt.deadline = performance.now() - 30000');
  f.poll();
  assert.equal(f.sent(), 0);
  assert.equal(f.notSent().length, 1, 'timed out: today\'s line');
});

test('1: an edited draft, another chat or another account: not sent by itself, today\'s line', async () => {
  const edited = fixture();
  await edited.send();
  edited.element('msg-input').value = 'changed';
  edited.run('_clearComposerSendAttempt()');   // the input event
  edited.checkEnds();
  assert.equal(edited.sent(), 0);
  assert.equal(edited.notSent().length, 1);
  const moved = fixture();
  await moved.send();
  moved.run(`active = { conn_id: ${K(NET)}, target: 'carol' }`);
  moved.checkEnds(); moved.poll();
  assert.equal(moved.sent(), 0);
  assert.deepEqual(moved.notSent().map(n => n.target), ['bob'], 'the line goes to the chat it was for');
  const again = fixture();
  await again.send();
  again.run('_composerAutoReleased = { user: "alice", draft: __attempt.draft, at: Date.now() }');   // just auto-sent once
  again.checkEnds(); again.poll();
  assert.equal(again.sent(), 0, 'no loop: the same draft is not sent by itself twice in a row');
});

test('1: e2eSignalOnceSettled only answers yes for a usable encrypted chat with no setup running', () => {
  const f = fixture();
  assert.equal(f.run(`e2eSignalOnceSettled('bob', ${K(NET)})`), false, 'still checking');
  f.checkEnds();
  assert.equal(f.run(`e2eSignalOnceSettled('bob', ${K(NET)})`), true);
  for (const [name, code, undo] of [
    ['resync pending', 'E2E._resyncPending = true', 'E2E._resyncPending = false'],
    ['keys loading', 'E2E._bootPhase = "loading"', 'E2E._bootPhase = "ready"'],
    ['locked', 'E2E.keyReady = false', 'E2E.keyReady = true'],
    ['a channel', null, null],
    ['several recipients', null, null],
  ]) {
    if (code) f.run(code);
    const target = name === 'a channel' ? '#chan' : name === 'several recipients' ? 'bob,carol' : 'bob';
    assert.equal(f.run(`e2eSignalOnceSettled(${K(target)}, ${K(NET)})`), false, name);
    if (undo) f.run(undo);
  }
});

test('1: a reaction or a file link waits for the check instead of being refused', async () => {
  const f = fixture();
  const st = f.run(`e2eTargetState('bob', { conn_id: ${K(NET)} })`);
  assert.equal(st.mode, 'blocked');
  assert.equal(st.readiness, 'checking', 'reactions.js and the file link wait while readiness is "checking"');
  const reactions = readFileSync(new URL('../static/reactions.js', import.meta.url), 'utf8');
  assert.match(reactions, /\['checking','loading'\]\.includes\(state\.readiness\)/, 'reactions wait for a checking chat');
  // The file link (app.js _autoSendUploadLink): encrypted only after the check ended.
  let encryptedAt = null;
  f.context.__encrypt = async () => { encryptedAt = f.run(`!!E2E._pendingOn[${K(f.k)}]`) ? 'during' : 'after'; return '[e2edm2]wire'; };
  f.run(`e2eEncryptOutgoing = (...a) => __encrypt(...a);
    var _uploads = {}, __queued = [];
    function _pubShareUrl(){ return 'https://example.test/pub/x'; }
    function _queueChatSend(p){ __queued.push(p.raw); }
    function addMessage(){} function isActive(){ return true; } function setActive(){}`);
  f.run(appFunction('_autoSendUploadLink'));
  const realSetTimeout = setTimeout;
  f.context.setTimeout = (fn, ms) => realSetTimeout(fn, 5);
  const done = f.run(`_autoSendUploadLink('u1', { url: '/pub/x', source_conn_id: ${K(NET)}, source_target: 'bob', filename: 'a.txt', original_name: 'a.txt' })`);
  await new Promise(r => realSetTimeout(r, 40));
  f.checkEnds();
  await done;
  assert.equal(encryptedAt, 'after', 'the link is encrypted once the check is over');
  assert.equal(f.run('JSON.stringify(__queued)'), K(['PRIVMSG bob :[e2edm2]wire']));
  assert.deepEqual(f.toasts, []);
});
