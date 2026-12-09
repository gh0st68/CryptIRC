// Round 2 review fixes (REVIEW-R2-A): the contact's "Turn on" behaves like /encrypt on, a chat
// encrypted on purpose never goes out in clear, one device acts on "turned on", honest
// wording for silence / busy / held-up keys, and the prompt's small fixes. Loads
// static/e2e.js into a vm; no servers.
// Usage: node scripts/test-e2e-r2fx-A.mjs [path/to/e2e.js]
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import vm from 'node:vm';

const engine = readFileSync(process.argv[2] || new URL('../static/e2e.js', import.meta.url), 'utf8');
const NET = '0f7e3c1a-1111-4222-8333-944455556666';
const key = nick => `@${NET}:${nick}`;
const tick = async (until, n = 100) => { for (let i = 0; i < n && !until(); i++) await new Promise(r => setImmediate(r)); };

function fixture({ state = null, policy = { enabled: false, asked: true, explicit: [], plain: [] } } = {}) {
  const store = new Map();
  const notices = [], sends = [], frames = [], problems = [], commands = [];
  const localStorage = { getItem: k => store.has(k) ? store.get(k) : null, setItem: (k, v) => store.set(k, String(v)), removeItem: k => store.delete(k) };
  const context = vm.createContext({
    TextEncoder, TextDecoder, atob, btoa, localStorage, console, crypto: globalThis.crypto,
    currentUser: 'alice', setTimeout: () => 0, clearTimeout: () => {},
    _isServiceNick: () => false, _dmTarget: nick => nick, getNick: () => 'alice',
    networks: [{ config: { id: NET }, connected: true }], buffers: {},
    getBuf: (c, t) => (context.buffers[`${c}/${String(t).toLowerCase()}`] ||= []),
    wsend: frame => { sends.push(frame); return true; },
    sysMsg: (cid, target, text, kind, extras) => { notices.push({ cid, target, text, extras }); context.getBuf(cid, target).push({ text, ...(extras || {}) }); },
    showToast: () => {}, updateE2EIndicator: () => {},
    isIgnored: () => false, getPmSettings: () => ({ enabled: false }), isPmAllowedFor: () => true,
  });
  context.window = context;
  const run = code => vm.runInContext(code, context);
  run(engine);
  context.__state = state;
  run(`E2E.state = __state; E2E.keyReady = true; E2E.identityReady = true; E2E._bootPhase = 'ready'; E2E._dmPolicyPending = null;`);
  if (policy) { context.__ev = policy; run('e2eOnDmPolicy(__ev)'); }
  context.__frames = frames; context.__problems = problems; context.__commands = commands;
  context.__saves = [];
  run(`
    _e2eWs = async msg => { __frames.push(msg); return true; };
    e2ePrepareChatProbe = () => undefined;
    _e2eRefreshAccountState = async () => true;
    _e2ePlainContextCurrent = () => true;
    _e2eRequestSession = async () => ({ blob: '', floor_blob: '' });
    e2eCheckOptOutSlot = async () => 'empty';
    e2eReportProblem = p => { __problems.push(p); };
    _wsReady = () => true;
    _e2eRunEncryptCommand = async (...args) => { __commands.push(args); };
    updateE2EIndicator = () => {};
    // A save that the test finishes (or fails) by hand.
    e2eSaveState = () => new Promise(resolve => __saves.push(resolve));
  `);
  const autoStart = async (nick, answer) => {
    const result = run(`_e2eAutoStart(${JSON.stringify(nick)}, ${JSON.stringify(key(nick))}, ${JSON.stringify(NET)}, {})`);
    await tick(() => frames.some(f => f.type === 'e2e_fetch_bundle' && f.username === nick && !f.answered));
    const frame = frames.find(f => f.type === 'e2e_fetch_bundle' && f.username === nick && !f.answered);
    if (frame) {
      frame.answered = true;
      context.__ev = { type: 'e2e_bundle_missing', conn_id: NET, req: frame.req, reason: answer };
      await run('e2eHandleEvent(__ev)');
    }
    return { outcome: await result, frame };
  };
  const event = async ev => { context.__ev = ev; await run('e2eHandleEvent(__ev)'); };
  return { run, notices, sends, frames, problems, commands, context, autoStart, event };
}
const stateWith = (dm, trust = {}) => ({ v: 1, seq: 3, idfp: 'x', trust, ch: {}, dm });
const K = JSON.stringify;

// Accepts the prompt for `nick`: waits for the save, finishes it with `saveOk`, then answers
// the server's result with `notified`.
async function acceptPrompt(f, nick, { saveOk = true, notified = true } = {}) {
  const done = f.run(`e2eAnswerEncryptRequest(${K(NET)}, ${K(nick)}, true)`);
  await tick(() => f.context.__saves.length > 0);
  const answeredEarly = f.frames.some(x => x.type === 'e2e_encrypt_request_answer');
  for (const resolve of f.context.__saves.splice(0)) resolve(saveOk);
  await tick(() => f.frames.some(x => x.type === 'e2e_encrypt_request_answer'), 50);
  const answer = f.frames.find(x => x.type === 'e2e_encrypt_request_answer');
  if (answer) await f.event({ type: 'e2e_encrypt_request_result', conn_id: NET, nick, accept: true, notified, req: answer.req });
  return { result: await done, answeredEarly, answer };
}

// H-1: the contact turned the chat off earlier (/encrypt off: on:0). Turn on must reopen it
// like /encrypt on: on:1 with a newer version (x kept), saved before the requester is told.
// On the base, `on` stayed 0: the contact's offer was refused and replies went out in clear.
test('H-1: Turn on reopens a chat turned off earlier, like /encrypt on, and waits for the save', async () => {
  const f = fixture({ state: stateWith({ [key('alice2')]: { on: 0, n: 4, plainFingerprint: '' } }) });
  const { result, answeredEarly, answer } = await acceptPrompt(f, 'alice2');
  assert.equal(answeredEarly, false, 'the requester is told only after the setting is saved');
  assert.ok(answer, 'then the answer goes out');
  assert.equal(result, true);
  const d = f.run(`E2E.state.dm[${K(key('alice2'))}]`);
  assert.equal(d.on, 1, 'turned on again');
  assert.equal(d.x, 1, 'encrypted on purpose');
  assert.ok(d.n > 4, 'a newer version than the "off"');
  assert.equal(f.run(`_e2eAutoEligible('alice2', ${K(key('alice2'))}, ${K(NET)})`), true, 'replies set up encryption');
  assert.ok(f.notices.some(n => /Encryption is on for this chat\. alice2's CryptIRC is setting it up\./.test(n.text)));
  // A failed save: nothing is said to be on, and the requester is not told.
  const g = fixture({ state: stateWith({ [key('bo')]: { on: 0, n: 2 } }) });
  const failed = await acceptPrompt(g, 'bo', { saveOk: false });
  assert.equal(failed.result, false);
  assert.equal(failed.answer, undefined, 'not answered');
  assert.ok(!g.notices.some(n => /Encryption is on/.test(n.text)));
  assert.ok(g.notices.some(n => /Could not save the encryption setting/.test(n.text)));
});

// H-1, second half: a typed message in a chat encrypted on purpose never falls through to
// plaintext, even when automatic setup can't run (on:0 with x:1, as before the fix).
test('H-1: a typed message to a chat encrypted on purpose is held, never sent in clear', async () => {
  const f = fixture({ state: stateWith({ [key('alice3')]: { on: 0, x: 1, n: 5 } }),
    policy: { enabled: false, asked: true, explicit: [key('alice3')], plain: [] } });
  const out = await f.run(`e2eEncryptOutgoing('alice3', 'a reply', ${K(NET)}, { auto: true })`);
  assert.notEqual(out, null, 'not plaintext');
  assert.equal(out?.e2eBlocked, true);
  assert.match(f.run('E2E.lastBlockReason'), /Encryption is on for this chat but isn't set up\. Your draft is still here/);
});

// L-1: the server says whether the requester could be told.
test('L-1: Turn on for a request that is gone says to ask them to send again', async () => {
  const f = fixture({ state: stateWith({}) });
  const { result } = await acceptPrompt(f, 'carl', { notified: false });
  assert.equal(result, true);
  assert.ok(f.notices.some(n => /carl's request has expired, so ask carl to send their message again/.test(n.text)), JSON.stringify(f.notices));
  assert.ok(!f.notices.some(n => /setting it up/.test(n.text)));
});

// ML-2 + L-2: the "turned on" event reaches every device; only the page holding the request
// it names starts the chat, and only once per chat in 10 minutes.
test('ML-2 / L-2: one device acts on "turned on", once; the others only say so', async () => {
  const explicit = { enabled: false, asked: true, explicit: [key('hank')], plain: [] };
  const asker = fixture({ state: stateWith({ [key('hank')]: { x: 1, n: 1 } }), policy: explicit });
  const other = fixture({ state: stateWith({ [key('hank')]: { x: 1, n: 1 } }), policy: explicit });
  const asked = await asker.autoStart('hank', 'peer-setup');
  assert.equal(asked.outcome, 'peer-setup');
  const ready = { type: 'e2e_peer_ready', conn_id: NET, nick: 'hank', req: asked.frame.req };
  await asker.event(ready);
  await other.event(ready);
  assert.equal(asker.commands.length, 1, 'the asking page sets the chat up');
  assert.equal(other.commands.length, 0, 'another device does not send a second request');
  assert.ok(other.notices.some(n => n.text === '🔐 hank turned on encryption for this chat. Send your message again to encrypt it.'));
  // L-2: whoever holds the nick answers "setup" then "ready" again: no new request for a while.
  const again = await asker.autoStart('hank', 'peer-setup');
  await asker.event({ ...ready, req: again.frame.req });
  assert.equal(asker.commands.length, 1, 'at most once per chat in 10 minutes');
  // A "ready" that names no request of this page does nothing more than say so.
  const third = fixture({ state: stateWith({ [key('hank')]: { x: 1, n: 1 } }), policy: explicit });
  await third.event({ ...ready, req: 'f'.repeat(32) });
  assert.equal(third.commands.length, 0);
});

// L-4: a contact known to use CryptIRC (pinned) in a chat not encrypted on purpose.
test('L-4: "turned on" from a known contact is shown and clears the hold', async () => {
  const pin = { [key('ivy')]: { fp: 'a'.repeat(64) } };
  const f = fixture({ state: stateWith({}, pin), policy: { enabled: true, asked: true, explicit: [], plain: [] } });
  f.run(`E2E.trustStore[${K(key('ivy'))}] = { fingerprint: '${'a'.repeat(64)}' }`);
  const asked = await f.autoStart('ivy', 'peer-setup');
  assert.equal(asked.outcome, 'peer-off');
  f.run(`_e2eNoteHeldAnswer(${K(NET.toLowerCase() + '\n' + key('ivy'))}, 'peer-setup', 60000)`);
  await f.event({ type: 'e2e_peer_ready', conn_id: NET, nick: 'ivy', req: asked.frame.req });
  assert.ok(f.notices.some(n => /ivy turned on encryption for this chat\. Send your message again/.test(n.text)), JSON.stringify(f.notices));
  assert.equal(f.run(`_e2eHeldAnswer(${K(NET.toLowerCase() + '\n' + key('ivy'))})`), null);
  assert.equal(f.commands.length, 0, 'the chat is not made "encrypted on purpose" behind the user\'s back');
});

// L-3: when the server saw their CryptIRC answer (pieces of the keys, "busy", a request of
// theirs) the keys were held up: never "doesn't seem to use CryptIRC". Silence is worded
// honestly. A late answer clears the hold.
test('L-3: honest wording for held-up keys, silence and busy; a late answer clears the hold', async () => {
  const explicit = { enabled: false, asked: true, explicit: [key('jo')], plain: [] };
  const f = fixture({ state: stateWith({ [key('jo')]: { x: 1, n: 1 } }), policy: explicit });
  assert.equal((await f.autoStart('jo', 'unconfirmed-known')).outcome, 'unconfirmed-held');
  assert.doesNotMatch(f.run(`_e2eBundleFailure('jo','unconfirmed-held')`), /doesn't seem to use CryptIRC/);
  const g = fixture({ state: stateWith({ [key('jo')]: { x: 1, n: 1 } }), policy: explicit });
  assert.equal((await g.autoStart('jo', 'unconfirmed')).outcome, 'peer-no-answer');
  assert.match(g.run(`_e2eBundleFailure('jo','peer-no-answer')`), /^jo didn't answer the encryption request: they may not use CryptIRC, or their CryptIRC is busy\. Nothing is sent unencrypted/);
  assert.match(g.run(`_e2eBundleFailure('jo','peer-busy')`), /busy with other encryption requests\. Nothing is sent unencrypted; try again in a few minutes\./);
  const held = K(NET.toLowerCase() + '\n' + key('jo'));
  assert.equal(g.run(`_e2eHeldAnswer(${held})`), 'peer-no-answer');
  await g.event({ type: 'e2e_bundle_late', conn_id: NET, nick: 'jo', req: 'x', plaintext_sent: false });
  assert.equal(g.run(`_e2eHeldAnswer(${held})`), null, 'their late answer shows they use CryptIRC');
  // /encrypt on that gets "unconfirmed-known": not "doesn't seem to use CryptIRC".
  const h = fixture({ state: stateWith({}) });
  h.run(`E2E._pendingOn = { [${K(key('kim'))}]: { t: Date.now(), target: 'kim', nick: 'kim', cid: ${K(NET)}, req: 'r1' } }`);
  await h.event({ type: 'e2e_bundle_missing', conn_id: NET, req: 'r1', reason: 'unconfirmed-known' });
  assert.ok(h.notices.some(n => /hasn't delivered a key reply from kim/.test(n.text)) && !h.notices.some(n => /doesn't seem to use CryptIRC/.test(n.text)), JSON.stringify(h.notices));
  // ML-1: a reconnect ends a pending /encrypt on at once, with a plain reason.
  h.run(`E2E._pendingOn = { [${K(key('kim'))}]: { t: Date.now(), target: 'kim', nick: 'kim', cid: ${K(NET)}, req: 'r2' } }`);
  await h.event({ type: 'e2e_bundle_missing', conn_id: NET, req: 'r2', reason: 'reconnecting' });
  assert.equal(h.run(`E2E._pendingOn[${K(key('kim'))}]`), undefined);
  assert.ok(h.notices.some(n => /Still connecting to the IRC network/.test(n.text)));
});

// L-5 + L-7: an ignored sender's prompt is reported (it doesn't count toward the caps); after
// a prompt was answered, a new request for that chat is shown again.
test('L-5 / L-7: ignored prompts are reported; a later request is shown again', async () => {
  const f = fixture({ state: stateWith({}) });
  f.context.isIgnored = nick => nick === 'spam';
  await f.event({ type: 'e2e_encrypt_request', conn_id: NET, nick: 'spam' });
  assert.equal(f.notices.length, 0, 'not shown');
  assert.deepEqual(JSON.parse(JSON.stringify(f.sends.at(-1))), { type: 'e2e_encrypt_request_answer', conn_id: NET, nick: 'spam', accept: false, ignored: true });
  await f.event({ type: 'e2e_encrypt_request', conn_id: NET, nick: 'lou' });
  await f.event({ type: 'e2e_encrypt_request_done', conn_id: NET, nick: 'lou' });
  await f.event({ type: 'e2e_encrypt_request', conn_id: NET, nick: 'lou' });
  assert.equal(f.notices.filter(n => n.text === '🔐 lou wants to encrypt this chat.').length, 2);
});
