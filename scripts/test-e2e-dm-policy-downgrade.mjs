// C-NEW-1: the server's copy of the DM encryption policy (dm_policy.json: plain JSON that the
// server, anyone who can write its data folder, or anyone with a session token can change)
// must never turn a chat this account's own authenticated settings know is encrypted into
// plain text. Usage: node scripts/test-e2e-dm-policy-downgrade.mjs [path/to/e2e.js]
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import vm from 'node:vm';

const engine = readFileSync(process.argv[2] || new URL('../static/e2e.js', import.meta.url), 'utf8');
const NET = '0f7e3c1a-1111-4222-8333-944455556666';
const key = nick => `@${NET}:${nick}`;

function fixture({ state = null, keyReady = true, hints = null } = {}) {
  const store = new Map();
  const notices = [];
  const sends = [];
  const localStorage = {
    getItem: k => store.has(k) ? store.get(k) : null,
    setItem: (k, v) => store.set(k, String(v)),
    removeItem: k => store.delete(k),
  };
  const context = vm.createContext({
    TextEncoder, TextDecoder, atob, btoa, localStorage, console,
    currentUser: 'alice',
    setTimeout: () => 0, clearTimeout: () => {},
    _isServiceNick: () => false,
    _dmTarget: nick => nick,
    getNick: () => 'alice',
    wsend: frame => { sends.push(frame); return true; },
    sysMsg: (...args) => notices.push(args),
  });
  context.window = context;
  const run = code => vm.runInContext(code, context);
  run(engine);
  if (hints) localStorage.setItem('cryptirc_e2e_hint_alice', JSON.stringify(hints));
  context.__state = state;
  run(`E2E.state = __state; E2E.keyReady = ${keyReady}; E2E._dmPolicyPending = null;`);
  // The server's word: delivered exactly like the real e2e_dm_policy event.
  const policy = ev => { context.__ev = ev; run('e2eOnDmPolicy(__ev)'); };
  const gated = nick => run(`_e2eDmGated(${JSON.stringify(key(nick))})`);
  return { run, policy, gated, notices, sends, localStorage, context };
}
const stateWith = dm => ({ v: 1, seq: 3, idfp: 'x', trust: {}, ch: {}, dm });

// Path 1, the paste's main case: the server turns the account off and empties `explicit`.
test('a forged "account off" does not turn an established encrypted chat plain', () => {
  const f = fixture({ state: stateWith({ [key('bob')]: { on: 1, n: 2 } }) });
  f.policy({ enabled: false, asked: true, explicit: [], plain: [] });
  assert.equal(f.gated('bob'), false, 'established chat must stay encrypted');
  assert.equal(f.run(`_e2eTargetGated('bob', '${NET}')`), false);
  assert.ok(f.notices.some(n => /stays encrypted/.test(n[2])), 'the disagreement is shown');
});

test('a chat encrypted on purpose before any session stays encrypted when the server drops it', () => {
  const f = fixture({ state: stateWith({ [key('carol')]: { x: 1, n: 1 } }) });
  f.policy({ enabled: false, asked: true, explicit: [], plain: [] });
  assert.equal(f.gated('carol'), false);
  f.policy({ enabled: true, asked: true, explicit: [], plain: [key('carol')] });
  assert.equal(f.gated('carol'), false, 'nor through a forged "they keep it off"');
});

test('a forged "they keep encryption off" does not release an established chat', () => {
  const f = fixture({ state: stateWith({ [key('bob')]: { on: 1, n: 2 } }) });
  f.policy({ enabled: true, asked: true, explicit: [], plain: [key('bob')] });
  assert.equal(f.gated('bob'), false);
});

// Review round 2: "they keep encryption off" never releases an encrypted chat by itself, even
// when the server shows the same identity (that proves who holds the nick, not their choice).
test('"they keep encryption off" with a matching identity asks the user instead of releasing', async () => {
  const f = fixture({ state: stateWith({ [key('bob')]: { on: 1, n: 3 } }) });
  f.policy({ enabled: true, asked: true, explicit: [], plain: [] });
  const reported = [];
  f.context.e2eReportProblem = p => reported.push(p.code);
  f.run(`E2E.trustStore[${JSON.stringify(key('bob'))}] = { fingerprint: 'fp' };
    E2E.dmSessions[${JSON.stringify(key('bob'))}] = { theirIdentityPub: 'dh', theirSignPub: 'sg' };`);
  await f.run(`_e2eHandlePeerPlain({ session: true, identity: ['dh', 'sg'] }, '${NET}', 'bob')`);
  assert.deepEqual(reported, ['peer-off']);
  assert.ok(!f.sends.some(s => s.type === 'e2e_set_dm_policy'), 'nothing marked plain');
  assert.equal(f.gated('bob'), false);
});

test('/encrypt off (authenticated) still makes a chat plain', () => {
  const f = fixture({ state: stateWith({ [key('bob')]: { on: 0, n: 4 } }) });
  f.policy({ enabled: false, asked: true, explicit: [], plain: [] });
  assert.equal(f.gated('bob'), true);
});

// Auto-encrypt: turning it off changes only how chats start (scripts/test-e2e-auto-encrypt.mjs).
test('the owner turning auto-encrypt off on an unlocked device keeps encrypted chats encrypted; new chats follow the switch', () => {
  const f = fixture({ state: stateWith({ [key('bob')]: { on: 1, n: 2 }, [key('carol')]: { on: 1, x: 1, n: 2 } }) });
  f.policy({ enabled: true, asked: true, explicit: [], plain: [] });
  f.run('e2eSetDmEncryption(false)');
  assert.equal(f.run(`E2E.state.dm['*acct'].off`), 1);
  f.policy({ enabled: false, asked: true, explicit: [], plain: [] });
  assert.equal(f.gated('bob'), false, 'a chat encrypted automatically stays encrypted (until /encrypt off bob)');
  assert.equal(f.gated('carol'), false, 'chat encrypted on purpose stays encrypted');
  assert.equal(f.gated('dave'), true, 'a new chat goes out normally');
  assert.ok(!f.notices.some(n => /stays encrypted/.test(n[2])), 'no warning for the owner\'s own choice');
});

test('chats with no encrypted history still follow the account setting (opt-in unchanged)', () => {
  const f = fixture({ state: stateWith({}) });
  f.policy({ enabled: false, asked: true, explicit: [], plain: [] });
  assert.equal(f.gated('dave'), true);
  f.policy({ enabled: true, asked: true, explicit: [], plain: [] });
  assert.equal(f.gated('dave'), false);
  f.policy({ enabled: false, asked: true, explicit: [key('dave')], plain: [] });
  assert.equal(f.gated('dave'), false, 'the server may always make a chat MORE encrypted');
});

test('/encrypt on records the choice in the authenticated settings', () => {
  const f = fixture({ state: stateWith({ [key('erin')]: { on: 0, n: 4 } }) });
  f.policy({ enabled: false, asked: true, explicit: [], plain: [] });
  f.run(`e2eMarkDmExplicit(${JSON.stringify(key('frank'))}, true); e2eMarkDmExplicit(${JSON.stringify(key('erin'))}, true)`);
  assert.deepEqual(JSON.parse(f.run(`JSON.stringify(E2E.state.dm[${JSON.stringify(key('frank'))}])`)), { x: 1, n: 1 });
  // A chat turned off keeps its version (its reopen bumps it), and is not protected until then.
  assert.deepEqual(JSON.parse(f.run(`JSON.stringify(E2E.state.dm[${JSON.stringify(key('erin'))}])`)), { on: 0, n: 4, x: 1 });
  f.policy({ enabled: false, asked: true, explicit: [], plain: [] });
  assert.equal(f.gated('frank'), false);
});

test('reopening an encrypted-on-purpose chat keeps the mark', () => {
  const f = fixture({ state: stateWith({ [key('erin')]: { on: 0, n: 4, x: 1 } }) });
  f.run(`_e2eStateSetDm(${JSON.stringify(key('erin'))}, true)`);
  assert.equal(f.run(`E2E.state.dm[${JSON.stringify(key('erin'))}].x`), 1);
  f.run(`_e2eStateSetDm(${JSON.stringify(key('erin'))}, false, true)`);
  assert.equal(f.run(`E2E.state.dm[${JSON.stringify(key('erin'))}].x`), undefined, '/encrypt off drops it');
});

// A page locked after a reload has no authenticated settings in memory: this device's hints.
test('locked after a reload: chats this device knows are encrypted stay protected', () => {
  const hints = { dm: [key('bob')], ch: [], pd: [key('bob')], px: [key('carol')], ao: false };
  const f = fixture({ state: null, keyReady: false, hints });
  f.policy({ enabled: false, asked: true, explicit: [], plain: [key('bob')] });
  assert.equal(f.gated('bob'), false);
  assert.equal(f.gated('carol'), false);
  assert.equal(f.gated('dave'), true);
  // The owner turned auto-encrypt off on this device while locked: the chats stay encrypted.
  f.run('e2eSetDmEncryption(false)');
  assert.equal(f.gated('bob'), false);
  assert.equal(f.gated('carol'), false);
  assert.equal(f.gated('dave'), true);
});

test('the hints written from the authenticated settings carry the protection', () => {
  const f = fixture({ state: stateWith({ [key('bob')]: { on: 1, n: 2 }, [key('carol')]: { x: 1, n: 1 }, [key('gus')]: { on: 1, po: 1, n: 3 }, '*acct': { off: 1, n: 1 } }) });
  f.run('_e2eHintsRefresh()');
  const h = JSON.parse(f.localStorage.getItem('cryptirc_e2e_hint_alice'));
  assert.deepEqual(h.pd, [key('bob')], 'a chat the user chose to send normally is left out');
  assert.deepEqual(h.px, [key('carol')]);
  assert.equal(h.ao, true);
  assert.ok(!h.dm.includes('*acct'));
});

test('a learned "keeps encryption off" mark stops counting when it expires', () => {
  const f = fixture({ state: stateWith({}) });
  const past = Math.floor(Date.now() / 1000) - 10, future = Math.floor(Date.now() / 1000) + 3600;
  f.policy({ enabled: true, asked: true, explicit: [], plain: [key('hank'), key('ivy')],
    plain_expires: { [key('hank')]: past, [key('ivy')]: future } });
  assert.equal(f.gated('hank'), false, 'expired: checked again');
  assert.equal(f.gated('ivy'), true);
  // Judged on the server's clock: a device clock 2 hours slow does not keep it alive.
  const srv = Math.floor(Date.now() / 1000) + 7200;
  f.policy({ enabled: true, asked: true, explicit: [], plain: [key('ivy')], plain_expires: { [key('ivy')]: future }, server_now: srv });
  assert.equal(f.gated('ivy'), false);
});

test('locked /encrypt off does not claim a protected chat is plain', () => {
  const hints = { dm: [key('bob')], ch: [], pd: [key('bob')], px: [], ao: false };
  const f = fixture({ state: null, keyReady: false, hints });
  f.policy({ enabled: false, asked: true, explicit: [key('bob')], plain: [] });
  assert.equal(f.run(`_e2eDmKeptEncrypted(${JSON.stringify(key('bob'))}, true, false)`), true);
});

// Review round 2, finding 1: an old authenticated "off" must not release chats after the owner
// turned encryption on again (from a locked page, or one the server shows as on).
test('a stale "off" record is corrected when the server shows encryption on', () => {
  const f = fixture({ state: stateWith({ [key('bob')]: { on: 1, n: 2 }, '*acct': { off: 1, t: 1, n: 1 } }) });
  f.policy({ enabled: true, asked: true, explicit: [], plain: [] });
  assert.equal(f.run(`E2E.state.dm['*acct'].off`), 0);
  f.policy({ enabled: false, asked: true, explicit: [], plain: [] });
  assert.equal(f.gated('bob'), false, 'a later forged "off" does not release the chat');
});

test('turning encryption on while locked is applied at the next unlock', () => {
  const f = fixture({ state: null, keyReady: false });
  f.policy({ enabled: false, asked: true, explicit: [], plain: [] });
  f.run('e2eSetDmEncryption(true)');
  f.context.__st = stateWith({ [key('bob')]: { on: 1, n: 2 }, '*acct': { off: 1, t: 1, n: 1 } });
  f.run('E2E.state = __st; E2E.keyReady = true; _e2eApplyAcctIntent()');
  assert.equal(f.run(`E2E.state.dm['*acct'].off`), 0);
});

// Finding 6: a locked-time "off" older than a newer recorded choice is not applied.
test('an old locked-time "off" does not override a newer "on"', () => {
  const f = fixture({ state: null, keyReady: false });
  f.policy({ enabled: true, asked: true, explicit: [], plain: [] });
  f.localStorage.setItem('cryptirc_e2e_acct_off_alice', JSON.stringify({ off: 1, t: 1000 }));
  f.context.__st = stateWith({ [key('bob')]: { on: 1, n: 2 }, '*acct': { off: 0, t: 5000, n: 3 } });
  f.policy({ enabled: false, asked: true, explicit: [], plain: [] });   // forged at unlock time
  f.run('E2E.state = __st; E2E.keyReady = true; _e2eApplyAcctIntent()');
  assert.equal(f.run(`E2E.state.dm['*acct'].off`), 0);
  assert.equal(f.gated('bob'), false);
});

// Finding 3: a server that asks the first-login question again can't release chats.
test('answering the (re-asked) opt-in question records nothing authenticated', () => {
  const f = fixture({ state: stateWith({ [key('bob')]: { on: 1, n: 2 } }) });
  f.policy({ enabled: null, asked: false, explicit: [], plain: [] });
  assert.equal(f.run(`E2E.state.dm['*acct']`), undefined);
  f.policy({ enabled: false, asked: true, explicit: [], plain: [] });
  assert.equal(f.gated('bob'), false);
});

// Finding 5: hints written before this update (no `pd`) still protect a locked page.
test('locked with hints from before the update: their dm list protects', () => {
  const f = fixture({ state: null, keyReady: false, hints: { dm: [key('bob')], ch: [] } });
  f.policy({ enabled: false, asked: true, explicit: [], plain: [] });
  assert.equal(f.gated('bob'), false);
  assert.equal(f.gated('dave'), true);
});

// Suspected item: a loaded session or pinned identity counts even without an `on` entry.
test('a loaded session or a pinned identity keeps the chat encrypted', () => {
  const f = fixture({ state: stateWith({}) });
  f.run(`E2E.dmSessions[${JSON.stringify(key('bob'))}] = {}; E2E.trustStore[${JSON.stringify(key('carol'))}] = { fingerprint: 'fp' };`);
  f.policy({ enabled: false, asked: true, explicit: [], plain: [] });
  assert.equal(f.gated('bob'), false);
  assert.equal(f.gated('carol'), false);
});

// Review round 2, suspected item: two devices writing the same version must not lose "on purpose".
test('a merge between equal versions keeps the "encrypted on purpose" mark', () => {
  const f = fixture({ state: stateWith({ [key('c')]: { on: 1, n: 1 } }) });
  f.context.__r = { dm: { [key('c')]: { x: 1, n: 1 } } };
  f.run('_e2eMergeStateInto(E2E.state, __r)');
  assert.equal(f.run(`E2E.state.dm[${JSON.stringify(key('c'))}].x`), 1);
  const g = fixture({ state: stateWith({ [key('c')]: { on: 1, n: 2 } }) });
  g.context.__r = { dm: { [key('c')]: { on: 0, n: 3 } } };
  g.run('_e2eMergeStateInto(E2E.state, __r)');
  assert.equal(g.run(`E2E.state.dm[${JSON.stringify(key('c'))}].x`), undefined, 'a newer /encrypt off still wins');
});

// The user's own "send normally" (pop-up / /encrypt peer-off) releases the chat; a server-only
// mark does not; their next encrypted message clears it.
test('/encrypt peer-off records the user\'s choice; encryption resumes when they encrypt again', async () => {
  const f = fixture({ state: stateWith({ [key('bob')]: { on: 1, n: 2 } }) });
  f.policy({ enabled: true, asked: true, explicit: [], plain: [key('bob')] });
  assert.equal(f.gated('bob'), false);
  f.run(`E2E._lockGen = 0; E2E.identityReady = true;`);
  f.run(`e2eSaveState = () => { const p = Promise.resolve(true); E2E._stateSaving = p; p.then(() => { if (E2E._stateSaving === p) E2E._stateSaving = null; }); return p; }`);   // a save that succeeds: peer-off waits for it
  await f.run(`handleEncryptCommand(['peer-off', 'bob'], '${NET}', 'bob')`);
  assert.equal(f.run(`E2E.state.dm[${JSON.stringify(key('bob'))}].po`), 1);
  assert.equal(f.gated('bob'), true);
  f.policy({ enabled: true, asked: true, explicit: [], plain: [] });
  assert.equal(f.gated('bob'), true, 'the user\'s choice holds even if the server drops its mark');
  f.run(`_e2eStateSetDm(${JSON.stringify(key('bob'))}, true)`);
  assert.equal(f.run(`E2E.state.dm[${JSON.stringify(key('bob'))}].po`), undefined);
  assert.equal(f.gated('bob'), false);
});

// Review round 3: /encrypt peer-off also works for a chat known only by a pinned identity.
test('/encrypt peer-off works for a pinned chat with no state entry', async () => {
  const f = fixture({ state: stateWith({}) });
  f.policy({ enabled: true, asked: true, explicit: [], plain: [key('bob')] });
  f.run(`E2E.trustStore[${JSON.stringify(key('bob'))}] = { fingerprint: 'fp' }; E2E._lockGen = 0; E2E.identityReady = true;`);
  assert.equal(f.gated('bob'), false);
  f.run(`e2eSaveState = () => { const p = Promise.resolve(true); E2E._stateSaving = p; p.then(() => { if (E2E._stateSaving === p) E2E._stateSaving = null; }); return p; }`);   // a save that succeeds: peer-off waits for it
  await f.run(`handleEncryptCommand(['peer-off', 'bob'], '${NET}', 'bob')`);
  assert.equal(f.gated('bob'), true);
});

// Round 3: a merge bringing the owner's "off" is not reverted by this page's older policy copy.
test('the owner\'s newer "off" is not undone by a state merge while the policy still says on', () => {
  const f = fixture({ state: stateWith({ [key('bob')]: { on: 1, n: 2 } }) });
  f.policy({ enabled: true, asked: true, explicit: [], plain: [] });
  f.context.__r = { dm: { '*acct': { off: 1, t: Date.now(), n: 5 } } };
  f.run('_e2eMergeStateInto(E2E.state, __r); _e2eApplyMergedState()');
  assert.equal(f.run(`E2E.state.dm['*acct'].off`), 1);
});
