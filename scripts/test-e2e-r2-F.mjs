// Round 2, fixer F: key exchange over CTCP, asked only on request (owner's decisions), the
// "<nick> wants to encrypt this chat" prompt, and item 7 (a pinned chat is never released to
// plaintext by a "keeps encryption off" answer). Loads static/e2e.js into a vm; no servers.
// Usage: node scripts/test-e2e-r2-F.mjs [path/to/e2e.js]
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import vm from 'node:vm';

const engine = readFileSync(process.argv[2] || new URL('../static/e2e.js', import.meta.url), 'utf8');
const NET = '0f7e3c1a-1111-4222-8333-944455556666';
const key = nick => `@${NET}:${nick}`;

function fixture({ state = null, keyReady = true, hints = null, policy = { enabled: true, asked: true, explicit: [], plain: [] } } = {}) {
  const store = new Map();
  const notices = [], sends = [], frames = [], problems = [], commands = [];
  const localStorage = {
    getItem: k => store.has(k) ? store.get(k) : null,
    setItem: (k, v) => store.set(k, String(v)),
    removeItem: k => store.delete(k),
  };
  const context = vm.createContext({
    TextEncoder, TextDecoder, atob, btoa, localStorage, console, crypto: globalThis.crypto,
    currentUser: 'alice',
    setTimeout: () => 0, clearTimeout: () => {},
    _isServiceNick: () => false,
    _dmTarget: nick => nick,
    getNick: () => 'alice',
    networks: [{ config: { id: NET }, connected: true }],
    buffers: {},
    getBuf: (c, t) => (context.buffers[`${c}/${String(t).toLowerCase()}`] ||= []),
    wsend: frame => { sends.push(frame); return true; },
    sysMsg: (cid, target, text, kind, extras) => { notices.push({ cid, target, text, extras }); context.getBuf(cid, target).push({ text, ...(extras || {}) }); },
    showToast: () => {},
    updateE2EIndicator: () => {},
  });
  context.window = context;
  const run = code => vm.runInContext(code, context);
  run(engine);
  if (hints) localStorage.setItem('cryptirc_e2e_hint_alice', JSON.stringify(hints));
  context.__state = state;
  run(`E2E.state = __state; E2E.keyReady = ${keyReady}; E2E.identityReady = ${keyReady}; E2E._bootPhase = 'ready'; E2E._dmPolicyPending = null;`);
  if (policy) { context.__ev = policy; run('e2eOnDmPolicy(__ev)'); }
  // The real discovery outcome handling, with the socket and the account checks stubbed.
  context.__frames = frames; context.__problems = problems; context.__commands = commands;
  run(`
    _e2eWs = async msg => { __frames.push(msg); return true; };
    e2ePrepareChatProbe = () => undefined;
    _e2eRefreshAccountState = async () => true;
    _e2ePlainContextCurrent = () => true;
    _e2eRequestSession = async () => ({ blob: '', floor_blob: '' });
    e2eReportProblem = p => { __problems.push(p); };
    _wsReady = () => true;
    _e2eRunEncryptCommand = async (...args) => { __commands.push(args); };
    e2eSaveState = async () => true;
    updateE2EIndicator = () => {};
  `);
  // Starts the real _e2eAutoStart, then delivers the server's answer to its key request.
  const autoStart = async (nick, answer) => {
    context.__approval = {};
    const result = run(`_e2eAutoStart(${JSON.stringify(nick)}, ${JSON.stringify(key(nick))}, ${JSON.stringify(NET)}, __approval)`);
    for (let i = 0; i < 50 && !frames.some(f => f.type === 'e2e_fetch_bundle' && f.username === nick && !f.answered); i++) await new Promise(r => setImmediate(r));
    const frame = frames.find(f => f.type === 'e2e_fetch_bundle' && f.username === nick && !f.answered);
    if (frame) {
      frame.answered = true;
      context.__ev = { type: 'e2e_bundle_missing', conn_id: NET, req: frame.req, reason: answer };
      await run('e2eHandleEvent(__ev)');
    }
    return { outcome: await result, frame, plain: !!context.__approval.plain };
  };
  return { run, notices, sends, frames, problems, commands, localStorage, context, autoStart };
}
const stateWith = (dm, trust = {}) => ({ v: 1, seq: 3, idfp: 'x', trust, ch: {}, dm });

// Item 7 (round-1 review): a pinned chat with no session and no on:1 entry. A nick squatter
// can answer our key request with "encryption off"; that must never release the chat to
// plaintext. On the base, a locked page did not know the chat was encrypted (its hints only
// listed on:1 chats) and sent it in clear ('missing').
test('item 7: a locked page keeps a pinned chat encrypted against a "keeps encryption off" answer', async () => {
  const pinned = stateWith({}, { [key('bob')]: { fp: 'f'.repeat(64) } });
  const unlocked = fixture({ state: pinned });
  unlocked.run('_e2eHintsRefresh()');
  const hints = JSON.parse(unlocked.localStorage.getItem('cryptirc_e2e_hint_alice'));
  assert.ok(hints.pd.includes(key('bob')), 'the hints list the pinned chat as encrypted');
  // After a reload, encryption locked: the server has just recorded "bob keeps it off".
  const locked = fixture({ state: null, keyReady: false, hints,
    policy: { enabled: true, asked: true, explicit: [], plain: [key('bob')] } });
  assert.equal(locked.run(`_e2eDmGated(${JSON.stringify(key('bob'))})`), false, 'not sent in clear');
  const { outcome, frame, plain } = await locked.autoStart('bob', 'peer-setup');
  assert.equal(frame.wait_for_peer, true, 'a known contact is asked (over CTCP) even while locked');
  assert.notEqual(outcome, 'missing');
  assert.equal(plain, false, 'no plaintext approval');
  assert.deepEqual(locked.problems.map(p => p.code), ['peer-off'], 'ask first, like /encrypt peer-off');
});

test('item 7: an unlocked page asks first too (peer-off), and never approves plaintext', async () => {
  const f = fixture({ state: stateWith({}, { [key('bob')]: { fp: 'f'.repeat(64) } }) });
  f.run(`E2E.trustStore[${JSON.stringify(key('bob'))}] = { fingerprint: '${'f'.repeat(64)}' }`);
  const { outcome, plain } = await f.autoStart('bob', 'peer-setup');
  assert.equal(outcome, 'peer-off');
  assert.equal(plain, false);
  assert.equal(f.problems[0]?.code, 'peer-off');
  assert.match(f.run(`_e2eBundleFailure('bob','peer-off')`), /stays encrypted until you choose/);
});

// Item 3 / owner's round-2 decision: CryptIRC never probes by itself. With the account
// setting on, an ordinary new chat is not asked (the server sends nothing without
// wait_for_peer), and the chat says once how to encrypt it.
test('item 3: no probe without an explicit request; one quiet hint line per chat', async () => {
  const f = fixture({ state: stateWith({}) });
  const first = await f.autoStart('carol', 'unsupported');
  assert.equal(first.frame.wait_for_peer, false, 'the server is told not to ask anyone');
  assert.equal(first.outcome, 'missing', 'an ordinary IRC chat');
  const hint = f.notices.filter(n => /doesn't look for other CryptIRC users by itself/.test(n.text));
  assert.equal(hint.length, 1);
  assert.match(hint[0].text, /\/encrypt on carol/);
  await f.autoStart('carol', 'unsupported');
  assert.equal(f.notices.filter(n => /by itself/.test(n.text)).length, 1, 'once per chat');
  // Account setting off: nothing at all (not even the hint).
  const off = fixture({ state: stateWith({}), policy: { enabled: false, asked: true, explicit: [], plain: [] } });
  assert.equal(off.run(`_e2eAutoEligible('dave', ${JSON.stringify(key('dave'))}, ${JSON.stringify(NET)})`), false);
});

// Item 5: an explicit chat waits for the contact; a client that doesn't know the CTCP, or
// silence, holds the message with a clear line (never plaintext), and the contact is not
// asked again on every retry.
test('item 5: explicit chat, contact without CryptIRC: held with a clear line, not re-probed at once', async () => {
  const f = fixture({ state: stateWith({ [key('erin')]: { x: 1, n: 1 } }), policy: { enabled: false, asked: true, explicit: [key('erin')], plain: [] } });
  const a = await f.autoStart('erin', 'peer-no-cryptirc');
  assert.equal(a.frame.wait_for_peer, true, 'an encrypted-on-purpose chat is asked over CTCP');
  assert.equal(a.outcome, 'peer-no-cryptirc');
  assert.equal(a.plain, false);
  assert.match(f.run(`_e2eBundleFailure('erin','peer-no-cryptirc')`), /^erin doesn't seem to use CryptIRC, so this chat can't be encrypted\..*\/encrypt off erin/);
  const frames = f.frames.length;
  const again = await f.autoStart('erin', 'peer-no-cryptirc');
  assert.equal(again.outcome, 'peer-no-cryptirc');
  assert.equal(f.frames.length, frames, 'no second CTCP right away');
  // Silence from someone not known to use CryptIRC: held too, worded honestly (R2FX-A: they
  // may not use CryptIRC, or their CryptIRC was too busy to answer)...
  const g = fixture({ state: stateWith({ [key('erin')]: { x: 1, n: 1 } }), policy: { enabled: true, asked: true, explicit: [key('erin')], plain: [] } });
  assert.equal((await g.autoStart('erin', 'unconfirmed')).outcome, 'peer-no-answer');
  // ...and "keys didn't arrive in time" (held) for a pinned contact.
  const h = fixture({ state: stateWith({ [key('erin')]: { x: 1, n: 1 } }, { [key('erin')]: { fp: 'a'.repeat(64) } }), policy: { enabled: true, asked: true, explicit: [key('erin')], plain: [] } });
  const held = await h.autoStart('erin', 'unconfirmed');
  assert.equal(held.outcome, 'unconfirmed-held');
  assert.equal(held.plain, false);
  // Setup required: they use CryptIRC with encryption off for us; they have been asked.
  const s = fixture({ state: stateWith({ [key('erin')]: { x: 1, n: 1 } }), policy: { enabled: true, asked: true, explicit: [key('erin')], plain: [] } });
  const setup = await s.autoStart('erin', 'peer-setup');
  assert.equal(setup.outcome, 'peer-setup');
  assert.match(s.run(`_e2eBundleFailure('erin','peer-setup')`), /^erin uses CryptIRC but hasn't turned on encryption\. They've been asked\./);
  const asked = s.frames.length;
  assert.equal((await s.autoStart('erin', 'peer-setup')).outcome, 'peer-setup');
  assert.equal(s.frames.length, asked, 'they were just asked: no second CTCP right away');
  s.context.__ev = { type: 'e2e_peer_ready', conn_id: NET, nick: 'erin', req: s.frames.at(-1).req };
  await s.run('e2eHandleEvent(__ev)');
  assert.equal(s.run(`_e2eHeldAnswer(${JSON.stringify(NET.toLowerCase() + '\n' + key('erin'))})`), null, 'their "turned on" clears it');
});

test('item 5: /encrypt on that times out tells the user plainly and offers setup instructions', async () => {
  const f = fixture({ state: stateWith({}) });
  f.run(`E2E._pendingOn = { [${JSON.stringify(key('frank'))}]: { t: Date.now(), target: 'frank', nick: 'frank', cid: ${JSON.stringify(NET)}, req: 'r1' } }`);
  f.context.__ev = { type: 'e2e_bundle_missing', conn_id: NET, req: 'r1', reason: 'unconfirmed' };
  f.context._e2eSetupRow = (cid, nick, text, action) => f.notices.push({ text, action });
  await f.run('e2eHandleEvent(__ev)');
  assert.ok(f.notices.some(n => /frank didn't answer the encryption request: they may not use CryptIRC/.test(n.text)), JSON.stringify(f.notices));
  assert.ok(f.notices.some(n => n.action === 'send'));
});

// Item 6: the contact's side.
test('item 6: one "wants to encrypt this chat" prompt per chat; Turn on / Not now answer it', async () => {
  const f = fixture({ state: stateWith({}), policy: { enabled: false, asked: true, explicit: [], plain: [] } });
  f.context.isIgnored = () => false;
  f.context.getPmSettings = () => ({ enabled: false });
  f.context.__ev = { type: 'e2e_encrypt_request', conn_id: NET, nick: 'gina' };
  await f.run('e2eHandleEvent(__ev)');
  await f.run('e2eHandleEvent(__ev)');
  const rows = f.notices.filter(n => n.extras?.e2eSetupAction === 'encrypt-request');
  assert.equal(rows.length, 1, 'shown once');
  assert.equal(rows[0].text, '🔐 gina wants to encrypt this chat.');
  assert.equal(await f.run(`e2eAnswerEncryptRequest(${JSON.stringify(NET)}, 'gina', false)`), true);
  assert.deepEqual(JSON.parse(JSON.stringify(f.sends.at(-1))), { type: 'e2e_encrypt_request_answer', conn_id: NET, nick: 'gina', accept: false });
  const accepted = f.run(`e2eAnswerEncryptRequest(${JSON.stringify(NET)}, 'gina', true)`);
  for (let i = 0; i < 50 && !f.frames.some(x => x.type === 'e2e_encrypt_request_answer'); i++) await new Promise(r => setImmediate(r));
  const answer = f.frames.find(x => x.type === 'e2e_encrypt_request_answer');
  assert.deepEqual({ ...answer, req: undefined }, { type: 'e2e_encrypt_request_answer', conn_id: NET, nick: 'gina', accept: true, req: undefined });
  f.context.__ev = { type: 'e2e_encrypt_request_result', conn_id: NET, nick: 'gina', accept: true, notified: true, req: answer.req };
  await f.run('e2eHandleEvent(__ev)');
  assert.equal(await accepted, true);
  assert.ok(f.sends.some(s => s.type === 'e2e_set_dm_policy' && s.explicit_add?.includes(key('gina'))), 'encrypted on purpose');
  assert.equal(f.run(`E2E.state.dm[${JSON.stringify(key('gina'))}].x`), 1, 'in the authenticated settings too');
  f.context.__ev = { type: 'e2e_encrypt_request_done', conn_id: NET, nick: 'GINA' };
  await f.run('e2eHandleEvent(__ev)');
  assert.equal(f.context.getBuf(NET, 'gina').find(m => m.text.includes('wants to')).e2eSetupAction, 'encrypt-request-done');
  // An ignored sender prompts nobody.
  const g = fixture({ state: stateWith({}) });
  g.context.isIgnored = () => true;
  g.context.getPmSettings = () => ({ enabled: false });
  g.context.__ev = { type: 'e2e_encrypt_request', conn_id: NET, nick: 'spam' };
  await g.run('e2eHandleEvent(__ev)');
  assert.equal(g.notices.length, 0);
});

test('item 6: the requester sets the chat up when the contact turned encryption on', async () => {
  const f = fixture({ state: stateWith({ [key('hank')]: { x: 1, n: 1 } }), policy: { enabled: false, asked: true, explicit: [key('hank')], plain: [] } });
  const asked = await f.autoStart('hank', 'peer-setup');
  f.context.__ev = { type: 'e2e_peer_ready', conn_id: NET, nick: 'hank', req: asked.frame.req };
  await f.run('e2eHandleEvent(__ev)');
  assert.deepEqual(f.commands.map(c => `${c[0][0]} ${c[0][1]}`), ['on hank']);
  assert.ok(f.notices.some(n => n.text === '🔐 hank turned on encryption for this chat.'));
  // Not a chat this account encrypts on purpose: ignored (a stray "ready" does nothing).
  const g = fixture({ state: stateWith({}) });
  g.context.__ev = { type: 'e2e_peer_ready', conn_id: NET, nick: 'ivan' };
  await g.run('e2eHandleEvent(__ev)');
  assert.equal(g.commands.length, 0);
});

test('wording: the account setting now means "accept encryption" (settings, /encrypt help, first-run question)', () => {
  assert.match(engine, /auto on\|off     — auto-encrypt private chats with other CryptIRC users/);
  assert.match(engine, /On: chats with people on this CryptIRC server who also have it on are encrypted by themselves\./);
  assert.match(engine, /To encrypt a chat with someone on another CryptIRC server, use <code>\/encrypt on &lt;nick&gt;<\/code>/);
  assert.match(engine, /with the Signal Protocol, so only you and the person you’re talking to can read them\. It works on every IRC network/);
  assert.doesNotMatch(engine, /when the other person has (it|encryption) too/);
  assert.doesNotMatch(engine, /a network with the CryptIRC bridge/);
});
