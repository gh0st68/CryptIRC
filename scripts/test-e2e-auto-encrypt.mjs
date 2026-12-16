// Auto-encrypt (the account switch that encrypts private chats by themselves, formerly
// "Encrypt private messages"). Turning it off changes only how chats start: a private chat
// that is encrypted stays encrypted until the user turns it off for that person
// (/encrypt off <nick>). It used to go back to normal messages when the owner turned the
// switch off, unless it had been encrypted on purpose. Also /encrypt auto on|off.
// Usage: node scripts/test-e2e-auto-encrypt.mjs [path/to/e2e.js]
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import vm from 'node:vm';

const engine = readFileSync(process.argv[2] || new URL('../static/e2e.js', import.meta.url), 'utf8');
const NET = '0f7e3c1a-1111-4222-8333-944455556666';
const key = nick => `@${NET}:${nick}`;
const K = nick => JSON.stringify(key(nick));

// A page with encryption unlocked and loaded (`state: null`: locked, with `hints`). Timers are
// collected: `tick()` runs the ones due within `ms` of the page's clock.
function fixture({ state = null, hints = null } = {}) {
  const store = new Map(), sends = [], notices = [], timers = [];
  let clock = 1_700_000_000_000, nextTimer = 1;
  const localStorage = {
    getItem: k => store.has(k) ? store.get(k) : null,
    setItem: (k, v) => store.set(k, String(v)),
    removeItem: k => store.delete(k),
  };
  class FakeDate extends Date { static now() { return clock; } }
  const context = vm.createContext({
    TextEncoder, TextDecoder, atob, btoa, localStorage, console, crypto: globalThis.crypto, Date: FakeDate,
    currentUser: 'alice',
    setTimeout: (fn, ms) => { const id = nextTimer++; timers.push({ id, fn, at: clock + (ms || 0) }); return id; },
    clearTimeout: id => { const i = timers.findIndex(t => t.id === id); if (i >= 0) timers.splice(i, 1); },
    _isServiceNick: () => false,
    _dmTarget: nick => nick,
    getNick: () => 'alice',
    wsend: frame => { sends.push(JSON.parse(JSON.stringify(frame))); return true; },
    sysMsg: (...args) => notices.push(String(args[2])),
    updateE2EIndicator: () => {},
    showToast: () => {},
  });
  context.window = context;
  const run = code => vm.runInContext(code, context);
  run(engine);
  if (hints) localStorage.setItem('cryptirc_e2e_hint_alice', JSON.stringify(hints));
  context.__state = state;
  run(`E2E.state = __state; E2E._dmPolicyPending = null; E2E._krReceived = true;
       E2E._serverHints = { peers: [], channels: [], disabledPsk: [], migrated: true };`);
  if (state) run(`E2E.keyReady = true; E2E.identityReady = true; E2E._bootPhase = 'ready'; E2E._booting = false;`);
  const policy = ev => { context.__ev = ev; run('e2eOnDmPolicy(__ev)'); };
  const tick = async ms => {
    const until = clock + ms;
    for (;;) {
      timers.sort((a, b) => a.at - b.at);
      if (!timers.length || timers[0].at > until) break;
      const t = timers.shift();
      clock = Math.max(clock, t.at);
      t.fn();
      await new Promise(r => setImmediate(r));
    }
    clock = until;
    await new Promise(r => setImmediate(r));
  };
  const gated = nick => run(`_e2eDmGated(${K(nick)})`);
  const plainTo = nick => run(`_e2eTargetGated('${nick}', '${NET}')`);
  const dm = nick => run(`JSON.stringify(E2E.state.dm[${K(nick)}] || null)`);
  const cmd = async (...args) => { context.__args = args; await run(`handleEncryptCommand(__args, '${NET}', 'bob')`); };
  return { run, policy, tick, gated, plainTo, dm, cmd, sends, notices, localStorage, context };
}
const stateWith = (dm, trust = {}) => ({ v: 1, seq: 3, idfp: 'x', trust, ch: {}, dm });
// bob: encrypted automatically. carol: encrypted on purpose. dave: turned off (/encrypt off).
// gus: the user chose to send normally because gus keeps encryption off. erin: a saved
// session only. fay: a pinned identity only (in the sealed settings).
function account() {
  const f = fixture({ state: stateWith({
    [key('bob')]: { on: 1, n: 2 }, [key('carol')]: { on: 1, x: 1, n: 2 }, [key('dave')]: { on: 0, n: 4 },
    [key('gus')]: { on: 1, po: 1, n: 3 },
  }, { [key('fay')]: { fp: 'fp-fay' } }) });
  f.run(`E2E.dmSessions[${K('erin')}] = { CKs: 'x', DHr: 'y', theirIdentityPub: 'dh', theirSignPub: 'sg' };
         E2E.trustStore[${K('erin')}] = { fingerprint: 'fp-erin' };
         E2E.trustStore[${K('fay')}] = { fingerprint: 'fp-fay' };   // a loaded page has its pins here too`);
  f.policy({ enabled: true, asked: true, explicit: [key('carol')], plain: [] });
  return f;
}

test('turning auto-encrypt off keeps every encrypted chat encrypted; only new chats go out normally', async () => {
  const f = account();
  for (const n of ['bob', 'carol', 'erin', 'fay', 'newbie']) assert.equal(f.gated(n), false, `${n}: encrypted while auto-encrypt is on`);
  f.run('e2eSetDmEncryption(false)');
  assert.equal(f.run(`E2E.state.dm['*acct'].off`), 1, 'the owner\'s choice is recorded (sealed)');
  f.policy({ enabled: false, asked: true, explicit: [key('carol')], plain: [] });
  for (const n of ['bob', 'carol', 'erin', 'fay']) {
    assert.equal(f.gated(n), false, `${n} stays encrypted`);
    assert.equal(f.plainTo(n), false, `${n} stays encrypted (as typed)`);
  }
  assert.equal(f.gated('newbie'), true, 'a new chat goes out like normal IRC');
  assert.equal(f.gated('dave'), true, 'a chat turned off stays off');
  assert.equal(f.gated('gus'), true, 'a chat the user chose to send normally stays so');
  // Kept by the rule itself (and on the server by the saved sessions), not by marking them
  // "encrypted on purpose": "send normally" (/encrypt peer-off) stays available for them.
  for (const n of ['bob', 'erin', 'fay', 'dave', 'gus']) assert.equal(JSON.parse(f.dm(n) === 'null' ? '{}' : f.dm(n)).x, undefined, `${n} is not marked`);
  for (const n of ['bob', 'erin', 'fay']) assert.equal(f.run(`_e2eDmAuthExplicit(${K(n)})`), false, `${n}: not "encrypted on purpose"`);
  assert.equal(f.dm('newbie'), 'null');
  assert.ok(!f.notices.some(n => /stays encrypted/.test(n)), 'no "settings disagree" warning for the owner\'s own choice');
  await f.tick(6000);
  const added = f.sends.filter(s => s.type === 'e2e_set_dm_policy').flatMap(s => s.explicit_add || []);
  assert.deepEqual(added, [], 'nothing is added to the server\'s "on purpose" list');
  // /encrypt off for one person (what it records) still makes that chat plain.
  f.run(`E2E.state.dm[${K('bob')}] = { on: 0, n: 9 }; delete E2E.dmSessions[${K('bob')}]; delete E2E.trustStore[${K('bob')}];
         e2eMarkDmExplicit(${K('bob')}, false);`);
  assert.equal(f.gated('bob'), true, '/encrypt off bob: plain');
  assert.equal(f.gated('erin'), false, 'the others stay encrypted');
});

test('/encrypt auto on|off is the switch; /encrypt enable|disable do the same; it says so once the server saved it', async () => {
  const f = account();
  // The server's answer that it saved the account's setting.
  const saved = on => f.policy({ enabled: on, asked: true, explicit: JSON.parse(f.run('JSON.stringify(E2E.dmPolicy.explicit)')), plain: [] });
  await f.cmd('auto');
  assert.match(f.notices.at(-1), /^Auto-encrypt is on\. Use \/encrypt auto on or \/encrypt auto off\.$/);
  await f.cmd('auto', 'OFF');
  assert.equal(f.run('E2E.dmPolicy.enabled'), false);
  assert.equal(f.run(`E2E.state.dm['*acct'].off`), 1);
  assert.equal(f.gated('bob'), false, 'bob stays encrypted');
  assert.equal(JSON.parse(f.dm('bob')).x, undefined, 'without being marked');
  assert.equal(f.notices.at(-1), '🔐 Saving: auto-encrypt off…', 'not "is off" before the server has it');
  await f.cmd('auto');
  assert.match(f.notices.at(-1), /^Auto-encrypt is being turned off \(saving…\)\./, 'the status says it is still saving');
  saved(false);
  assert.match(f.notices.at(-1), /^🔓 Auto-encrypt is off: new private chats are sent like normal IRC\. Chats that are encrypted now stay encrypted until you run \/encrypt off <nick> in them\./);
  await f.cmd('auto');
  assert.match(f.notices.at(-1), /^Auto-encrypt is off\./);
  await f.cmd('enable');
  assert.equal(f.run('E2E.dmPolicy.enabled'), true);
  assert.equal(f.run(`E2E.state.dm['*acct'].off`), 0);
  saved(true);
  assert.match(f.notices.at(-1), /^🔐 Auto-encrypt is on:/);
  await f.cmd('disable');
  assert.equal(f.run('E2E.dmPolicy.enabled'), false);
  saved(false);
  assert.match(f.notices.at(-1), /^🔓 Auto-encrypt is off:/);
  await f.cmd('auto', 'on');
  assert.equal(f.run('E2E.dmPolicy.enabled'), true);
  saved(true);
  const before = f.notices.length;
  await f.cmd('auto', 'maybe');
  assert.equal(f.run('E2E.dmPolicy.enabled'), true, 'anything but on/off changes nothing');
  assert.match(f.notices.at(-1), /Use \/encrypt auto on or \/encrypt auto off\./);
  assert.equal(f.notices.length, before + 1);
});

test('turned off while encryption is locked: this browser keeps its encrypted chats encrypted, also after the next unlock', () => {
  const hints = { dm: [key('bob')], ch: [], pd: [key('bob')], px: [], ao: false };
  const f = fixture({ state: null, hints });
  f.policy({ enabled: true, asked: true, explicit: [], plain: [] });
  f.run('e2eSetDmEncryption(false)');
  f.policy({ enabled: false, asked: true, explicit: [], plain: [] });
  assert.equal(f.gated('bob'), false, 'bob stays encrypted (held until unlock)');
  assert.equal(f.gated('newbie'), true, 'a new chat goes out normally');
  f.context.__st = stateWith({ [key('bob')]: { on: 1, n: 2 } });
  f.run(`E2E.state = __st; E2E.keyReady = true; E2E.identityReady = true; E2E._bootPhase = 'ready'; _e2eApplyAcctIntent()`);
  assert.equal(f.run(`E2E.state.dm['*acct'].off`), 1);
  assert.equal(JSON.parse(f.dm('bob')).x, undefined, 'not marked');
  assert.equal(f.gated('bob'), false);
});

test('auto-encrypt turned off by an older page: the chats it released are encrypted again on this page', () => {
  const f = fixture({ state: stateWith({ [key('bob')]: { on: 1, n: 2 }, '*acct': { off: 1, t: 1, n: 1 } }) });
  f.policy({ enabled: false, asked: true, explicit: [], plain: [] });
  assert.equal(f.gated('bob'), false, 'the owner\'s "off" no longer makes an encrypted chat plain');
  f.run('_e2eApplyAcctIntent()');
  assert.equal(JSON.parse(f.dm('bob')).x, undefined, 'without marking it');
  f.run('_e2eWarnPolicyMismatch()');
  assert.ok(!f.notices.some(n => /stays encrypted/.test(n)));
});

test('a forged "auto-encrypt off" still shows the disagreement, with how to send normally', () => {
  const f = fixture({ state: stateWith({ [key('bob')]: { on: 1, n: 2 } }) });
  f.policy({ enabled: false, asked: true, explicit: [], plain: [] });
  assert.equal(f.gated('bob'), false);
  assert.ok(f.notices.some(n => /stays encrypted\. Turning auto-encrypt off never makes an encrypted chat plain\. To send to bob normally, run \/encrypt off bob\./.test(n)));
  assert.equal(f.dm('bob'), JSON.stringify({ on: 1, n: 2 }), 'nothing is marked for a choice the owner did not make');
});

test('the first-login question and the switch say auto-encrypt', () => {
  assert.match(engine, /<div class="modal-title" id="e2e-dmq-title">🔐 Turn on auto-encrypt\?<\/div>/);
  assert.match(engine, /data-choice="on">Turn on auto-encrypt<\/button>/);
  assert.match(engine, /<strong>Auto-encrypt private messages<\/strong>/);
  assert.doesNotMatch(engine, /<code>\/encrypt disable<\/code> for all of them/, 'the question no longer says "disable" turns encrypted chats off');
});

test('an old nick-only record is kept encrypted on this device and nothing is published for it', async () => {
  // Codex audit: a bare "bob" entry on the server matches bob on every network.
  const f = fixture({ state: stateWith({ bob: { on: 1, n: 2 }, [key('carl')]: { on: 1, n: 2 } }, { bob: { fp: 'fp-bob' } }) });
  f.policy({ enabled: true, asked: true, explicit: [], plain: [] });
  f.run('e2eSetDmEncryption(false)');
  f.policy({ enabled: false, asked: true, explicit: [], plain: [] });
  assert.equal(f.run(`JSON.stringify(E2E.state.dm.bob)`), JSON.stringify({ on: 1, n: 2 }), 'not marked');
  assert.equal(f.run(`_e2eDmGated('bob')`), false, 'bob stays encrypted on this device');
  assert.equal(f.run(`_e2eDmGated(${K('carl')})`), false, 'carl too');
  await f.tick(6000);
  const added = f.sends.filter(s => s.type === 'e2e_set_dm_policy').flatMap(s => s.explicit_add || []);
  assert.deepEqual(added, [], 'nothing reaches the server\'s "on purpose" list');
});

test('/encrypt auto says when the change could not be sent yet', async () => {
  const f = account();
  f.run('wsend = () => false');
  await f.cmd('auto', 'off');
  assert.ok(f.notices.some(n => /^🔐 Not connected: auto-encrypt off is saved when the connection is back\.$/.test(n)), f.notices.join('\n'));
});

test('an old nick-only "encrypted on purpose" mark is never published again (a network-scoped one is)', async () => {
  const f = fixture({ state: stateWith({ bob: { on: 1, x: 1, n: 2 }, [key('carl')]: { on: 1, x: 1, n: 2 } }) });
  f.policy({ enabled: false, asked: true, explicit: [], plain: [] });
  f.run('_e2eSyncExplicitMarksSoon()');
  await f.tick(6000);
  const added = f.sends.filter(s => s.type === 'e2e_set_dm_policy').flatMap(s => s.explicit_add || []);
  assert.deepEqual(added, [key('carl')]);
  assert.equal(f.run(`_e2eDmGated('bob')`), false, 'bob stays encrypted on this device');
});

test('/encrypt off is one change, saved only when the server lists the chat as off', () => {
  // Fourth audit: the "on purpose" mark and the "off" were two writes; the answer to the first
  // ended the wait although the second could be lost.
  const f = account();
  f.run(`e2eSetDmPolicy({ explicit_remove: [${K('carol')}], off_add: [${K('carol')}] })`);
  const frames = f.sends.filter(s => s.type === 'e2e_set_dm_policy');
  assert.deepEqual([frames.at(-1).explicit_remove, frames.at(-1).off_add], [[key('carol')], [key('carol')]], 'sent together');
  f.policy({ enabled: true, asked: true, explicit: [], plain: [], off: [] });
  assert.ok(f.run('!!E2E._dmPolicyPending'), 'not saved: the server does not list carol as off yet');
  f.policy({ enabled: true, asked: true, explicit: [], plain: [], off: [key('carol')] });
  assert.ok(f.run('!E2E._dmPolicyPending'), 'saved');
  // Two "off" changes before the server answered: both are kept, not the last one only.
  f.run(`e2eSetDmPolicy({ off_add: [${K('bob')}] }); e2eSetDmPolicy({ off_add: [${K('dave')}] })`);
  assert.deepEqual(JSON.parse(f.run('JSON.stringify(E2E._dmPolicyPending.change.off_add)')).sort(), [key('bob'), key('dave')].sort());
  f.policy({ enabled: true, asked: true, explicit: [], plain: [], off: [key('carol'), key('bob'), key('dave')] });
  assert.ok(f.run('!E2E._dmPolicyPending'));
  // A server from before the "off" field: not checked (as before).
  f.run(`e2eSetDmPolicy({ off_add: [${K('bob')}] })`);
  f.policy({ enabled: true, asked: true, explicit: [], plain: [] });
  assert.ok(f.run('!E2E._dmPolicyPending'));
});

// /encrypt off with the storage and session steps stubbed (they are tested elsewhere): what it
// acts on and what it says.
function offFixture() {
  const f = account();
  f.run(`E2E.channelKeys[${K('#chan')}] = {}; E2E.channelKeys['#chan'] = {};
    _e2eReq = async () => { if (globalThis.__duringLoad) globalThis.__duringLoad(); return { channels: ['#chan', ${K('#chan')}], peers: [${K('bob')}] }; };
    _e2eCloseSessionSlot = async () => true; _e2eDropSession = async () => {}; _withRatchetLock = async (k, fn) => fn();
    E2E._stateSaving = null; updateE2EIndicator = () => {};`);
  return f;
}

test('/encrypt off <nick> typed in a channel turns off that person, never the channel', async () => {
  // Fifth audit (high): the channel's shared key was removed instead.
  const f = offFixture();
  f.context.__args = ['off', 'bob'];
  await f.run(`handleEncryptCommand(__args, '${NET}', '#chan')`);
  assert.ok(f.run(`!!E2E.channelKeys[${K('#chan')}] && !!E2E.channelKeys['#chan']`), 'the channel keeps its key');
  const off = f.sends.filter(s => s.type === 'e2e_set_dm_policy').flatMap(s => s.off_add || []);
  assert.deepEqual(off, [key('bob')], 'bob is turned off');
  assert.ok(!f.notices.some(n => /#chan/.test(n) && /disabled|off/i.test(n)), f.notices.join('\n'));
});

test('/encrypt off says done only once the server lists the chat as off', async () => {
  const f = offFixture();
  f.context.__args = ['off', 'bob'];
  await f.run(`handleEncryptCommand(__args, '${NET}', 'bob')`);
  assert.equal(f.notices.at(-1), '🔐 Turning encryption off for bob: saving…');
  f.policy({ enabled: true, asked: true, explicit: [key('carol')], plain: [], off: [] });
  assert.ok(!f.notices.some(n => /^🔓/.test(n)), 'not yet');
  f.policy({ enabled: true, asked: true, explicit: [key('carol')], plain: [], off: [key('bob')] });
  assert.match(f.notices.at(-1), /^🔓 (Encryption disabled|No encryption active) for bob$/);
});

test('/encrypt off changes nothing when their identity comes into doubt while it runs', async () => {
  const f = offFixture();
  f.context.__duringLoad = () => f.run(`E2E.trustStore[${K('bob')}] = { fingerprint: 'old', keyChanged: true, pendingFingerprint: 'new' }`);
  f.context.__args = ['off', 'bob'];
  await f.run(`handleEncryptCommand(__args, '${NET}', 'bob')`);
  assert.match(f.notices.at(-1), /identity changed while encryption was being turned off, so nothing was changed/);
  assert.equal(f.run(`E2E.state.dm[${K('bob')}].on`), 1, 'still on');
  assert.deepEqual(f.sends.filter(s => s.type === 'e2e_set_dm_policy' && s.off_add?.length), []);
});

test('when "send normally" ends because they encrypt again, the server\'s exception ends too', () => {
  // Fifth audit (high): the server kept treating the chat as plain for the terminal client, MCP and bots.
  const f = account();
  f.run(`E2E.state.dm[${K('gus')}] = { on: 1, po: 1, pt: 1, n: 3 };`);
  f.policy({ enabled: false, asked: true, explicit: [key('carol')], plain: [key('gus')], off: [] });
  f.run(`_e2ePeerOffEnds(${K('gus')}, { at: Date.now() }, true)`);
  const removed = f.sends.filter(s => s.type === 'e2e_set_dm_policy').flatMap(s => s.plain_remove || []);
  assert.deepEqual(removed, [key('gus')]);
  assert.equal(JSON.parse(f.dm('gus')).po, undefined, 'encrypted again on the page too');
});

test('every way back to encrypted ends the server\'s "send normally" too (a restored session, a fresh key exchange)', () => {
  // Sixth review (high): only one receive path told the server.
  const f = account();
  f.run(`E2E.state.dm[${K('gus')}] = { on: 1, po: 1, pt: 1, n: 3 };`);
  f.policy({ enabled: false, asked: true, explicit: [key('carol')], plain: [key('gus')], off: [] });
  f.run(`_e2eStateSetDm(${K('gus')}, true)`);   // what those paths call
  const removed = f.sends.filter(s => s.type === 'e2e_set_dm_policy').flatMap(s => s.plain_remove || []);
  assert.deepEqual(removed, [key('gus')]);
});

test('a line to several nicks: the real nick "status" counts as a pinned contact too', () => {
  // Sixth review (high): the page's own name for that chat hid the pin.
  const f = account();
  f.run(`_e2eRealTarget = t => t === '\\u200bstatus' ? 'status' : t; E2E.trustStore[${K('status')}] = { fingerprint: 'fp-status' };`);
  assert.equal(f.run(`e2ePinnedContact('\\u200bstatus', '${NET}')`), true);
  assert.equal(f.run(`e2ePinnedContact('status', '${NET}')`), true);
  assert.equal(f.run(`e2ePinnedContact('nobody', '${NET}')`), false);
});

test('Encrypt this chat on a locked page carries on by itself once encryption is unlocked', async () => {
  const f = account();
  f.run(`E2E.keyReady = false; e2ePromptDeviceUnlock = async () => {};`);
  f.context.__args = ['on', 'newbie'];
  await f.run(`handleEncryptCommand(__args, '${NET}', 'newbie')`);
  assert.match(f.notices.at(-1), /Unlock encryption to continue/);
  const ran = [];
  f.run(`E2E.keyReady = true;`);
  f.context.__ran = ran;
  f.run(`handleEncryptCommand = (a, c, t) => { __ran.push([a.join(' '), t]); }; _e2eRunAfterUnlock(_e2eUser());`);
  await f.tick(10);
  assert.equal(JSON.stringify(ran), JSON.stringify([['on newbie', 'newbie']]));
  f.run(`_e2eRunAfterUnlock(_e2eUser());`);
  await f.tick(10);
  assert.equal(ran.length, 1, 'once');
});

test('seventh review: a pinned contact counts on a locked page and under another way of writing the nick', () => {
  const hints = { dm: [], ch: [], pd: [key('zed')], px: [], ao: false };
  const f = fixture({ state: null, hints });
  f.policy({ enabled: false, asked: true, explicit: [], plain: [] });
  assert.equal(f.run(`e2ePinnedContact('zed', '${NET}')`), true, 'locked: this device\'s own record');
  assert.equal(f.run(`e2ePinnedContact('zed!u@host.example', '${NET}')`), true, 'nick!user@host');
  assert.equal(f.run(`e2ePinnedContact('other', '${NET}')`), false);
});

test('seventh review: /encrypt off stops when another device accepted a replacement key meanwhile', async () => {
  const f = offFixture();
  f.run(`E2E.trustStore[${K('bob')}] = { fingerprint: 'fp-old' };`);
  f.context.__duringLoad = () => f.run(`E2E.trustStore[${K('bob')}] = { fingerprint: 'fp-new' }`);   // accepted elsewhere: no warning flag
  f.context.__args = ['off', 'bob'];
  await f.run(`handleEncryptCommand(__args, '${NET}', 'bob')`);
  assert.match(f.notices.at(-1), /identity changed while encryption was being turned off/);
  assert.equal(f.run(`E2E.state.dm[${K('bob')}].on`), 1);
  assert.deepEqual(f.sends.filter(s => s.type === 'e2e_set_dm_policy' && s.off_add?.length), []);
});

test('seventh review: a "send normally" left on the server after the page encrypts again is removed after loading', async () => {
  const f = account();
  // gus: encrypted again in the sealed settings; the server still lists him (lost update). hal: a learned mark. ida: still "send normally".
  f.run(`E2E.state.dm[${K('gus')}] = { on: 1, n: 5 }; E2E.state.dm[${K('ida')}] = { on: 1, po: 1, n: 2 }; E2E.state.dm[${K('hal')}] = { on: 1, n: 2 };`);
  f.policy({ enabled: false, asked: true, explicit: [key('carol')], plain: [key('gus'), key('hal'), key('ida')], off: [],
    plain_expires: { [key('hal')]: Math.floor(Date.now() / 1000) + 3600 }, server_now: Math.floor(Date.now() / 1000) });
  // The settings as saved now: the same for gus; another device's newer "send normally" for hal2.
  f.run(`E2E.state.dm[${K('hal2')}] = { on: 1, n: 2 };
    globalThis.__saved = JSON.parse(JSON.stringify(E2E.state)); __saved.dm[${K('hal2')}] = { on: 1, po: 1, n: 3 };
    _e2eRequestSession = async () => ({ blob: 'x' }); _e2eDecodeState = async () => __saved;`);
  f.policy({ enabled: false, asked: true, explicit: [key('carol')], plain: [key('gus'), key('hal'), key('ida'), key('hal2')], off: [],
    plain_expires: { [key('hal')]: Math.floor(Date.now() / 1000) + 3600 }, server_now: Math.floor(Date.now() / 1000) });
  f.run('_e2eReconcilePlainSoon(10)');
  await f.tick(50);
  await new Promise(r => setTimeout(r, 20));
  const removed = f.sends.filter(s => s.type === 'e2e_set_dm_policy').flatMap(s => s.plain_remove || []);
  assert.deepEqual(removed, [key('gus')], 'hal2: another device chose "send normally" since: kept');
});

test('seventh review: /encrypt off is done only when the server shows the chat off AND not encrypted on purpose', async () => {
  const f = offFixture();
  f.context.__args = ['off', 'bob'];
  await f.run(`handleEncryptCommand(__args, '${NET}', 'bob')`);
  f.policy({ enabled: true, asked: true, explicit: [key('carol'), key('bob')], plain: [], off: [key('bob')] });
  assert.ok(!f.notices.some(n => /^🔓/.test(n)), 'contradictory answer: not done');
  f.policy({ enabled: true, asked: true, explicit: [key('carol')], plain: [], off: [key('bob')] });
  assert.match(f.notices.at(-1), /^🔓/);
});

test('seventh review: closing the unlock prompt drops the waiting /encrypt on', async () => {
  const f = account();
  f.run(`E2E.keyReady = false; E2E._vaultUp = true; e2ePromptDeviceUnlock = async () => {};`);
  f.context.__args = ['on', 'newbie'];
  await f.run(`handleEncryptCommand(__args, '${NET}', 'newbie')`);
  assert.equal(f.run('E2E._afterUnlock'), null);
  // With the vault screen first, it waits (that unlock leads to the encryption unlock).
  f.run(`E2E._vaultUp = false;`);
  await f.run(`handleEncryptCommand(__args, '${NET}', 'newbie')`);
  assert.ok(f.run('!!E2E._afterUnlock'));
});

test('eighth review: the "off" is never saved against a replacement identity, also when re-applied after a merge', () => {
  const f = account();
  f.run(`E2E.state.trust[${K('bob')}] = { fp: 'fp-old' }; E2E.trustStore[${K('bob')}] = { fingerprint: 'fp-old' };`);
  // Another device's newer settings arrive with a replacement key first.
  f.run(`E2E.state.trust[${K('bob')}] = { fp: 'fp-new' }; E2E.trustStore[${K('bob')}] = { fingerprint: 'fp-new' };`);
  f.run(`_e2eStateSetDm(${K('bob')}, false, true, null, 'fp-old')`);
  assert.equal(f.run(`E2E.state.dm[${K('bob')}].on`), 1, 'not turned off for the new identity');
  f.run(`_e2eStateSetDm(${K('bob')}, false, true, null, 'fp-new')`);
  assert.equal(f.run(`E2E.state.dm[${K('bob')}].on`), 0);
  assert.equal(f.run(`E2E.state.dm[${K('bob')}].plainFingerprint`), 'fp-new');
});

test('eighth review: after a reconnect an unsaved /encrypt off waits for the reloaded settings, and a newer /encrypt on wins', async () => {
  const f = account();
  f.run(`E2E._dmPolicyPending = null; wsend = () => false;`);
  f.run(`e2eSetDmPolicy({ off_add: [${K('bob')}] })`);          // not sent (connection down)
  f.run(`wsend = (fr) => { __sent.push(JSON.parse(JSON.stringify(fr))); return true; }`.replace('__sent', 'globalThis.__sent'));
  f.context.__sent = [];
  f.run(`E2E._resyncPending = true;`);
  f.policy({ enabled: true, asked: true, explicit: [key('carol')], plain: [], off: [] });   // reconnect: policy first
  assert.equal(f.context.__sent.filter(s => s.type === 'e2e_set_dm_policy').length, 0, 'not resent before the settings reload');
  // The reloaded settings: bob was encrypted on purpose again on another device.
  f.run(`E2E.state.dm[${K('bob')}] = { on: 1, x: 1, n: 9 }; E2E._resyncPending = false; E2E._resyncTicket = 7; _e2eResyncDone(7);`);
  await f.tick(10);
  const offs = f.context.__sent.filter(s => s.type === 'e2e_set_dm_policy').flatMap(s => s.off_add || []);
  assert.deepEqual(offs, [], 'the old off is dropped');
});

test('ninth review: a deferred /encrypt off stays out of a later save (the Auto-encrypt switch) until the reload', () => {
  const f = account();
  f.context.__sent = [];
  f.run(`E2E._dmPolicyPending = null; wsend = () => false; e2eSetDmPolicy({ off_add: [${K('bob')}] });
    wsend = fr => { __sent.push(JSON.parse(JSON.stringify(fr))); return true; }; E2E._resyncPending = true;`);
  f.policy({ enabled: true, asked: true, explicit: [key('carol')], plain: [], off: [] });   // reconnect: held back
  f.run(`e2eSetDmEncryption(false)`);                                                         // the switch, right away
  const frames = f.context.__sent.filter(s => s.type === 'e2e_set_dm_policy');
  assert.ok(frames.length >= 1, 'the switch is saved');
  assert.ok(frames.every(fr => !(fr.off_add || []).length), JSON.stringify(frames));
});

test('ninth review: /encrypt off from the lock menu stops if the identity is not the one confirmed there', async () => {
  const f = offFixture();
  f.run(`E2E.trustStore[${K('bob')}] = { fingerprint: 'fp-new' };
    E2E._offApproved = { cid: '${NET}', target: 'bob', fp: 'fp-old', at: Date.now() };`);
  f.context.__args = ['off', 'bob'];
  await f.run(`handleEncryptCommand(__args, '${NET}', 'bob')`);
  assert.match(f.notices.at(-1), /identity changed after you confirmed, so nothing was changed/);
  assert.equal(f.run(`E2E.state.dm[${K('bob')}].on`), 1);
});

test('ninth review: a stored session with another identity is not closed by /encrypt off', async () => {
  const f = offFixture();
  f.run(`E2E.trustStore[${K('bob')}] = { fingerprint: 'fp-old' };
    computeIdentityFingerprint = async () => 'fp-someone-else';
    _e2eCloseSessionSlot = async (k, partner, gen, disposition) => (await disposition({ theirIdentityPub: 'dh', theirSignPub: 'sg' })) === 'close';`);
  f.context.__args = ['off', 'bob'];
  await f.run(`handleEncryptCommand(__args, '${NET}', 'bob')`);
  assert.match(f.notices.join('\n'), /belongs to another encryption identity than the one you turned off/);
  assert.equal(f.run(`E2E.state.dm[${K('bob')}].on`), 1);
});

test('tenth review: an unsaved /encrypt off from before a reconnect is held back as soon as the socket changed', () => {
  const f = account();
  f.context.__sent = [];
  f.run(`E2E._dmPolicyPending = null; ws = { id: 'old' }; wsend = () => false; e2eSetDmPolicy({ off_add: [${K('bob')}] });
    ws = { id: 'new' }; E2E._resyncPending = true;                     // reconnected, no policy event yet
    wsend = fr => { __sent.push(JSON.parse(JSON.stringify(fr))); return true; };
    e2eSetDmEncryption(false);`);
  const frames = f.context.__sent.filter(s => s.type === 'e2e_set_dm_policy');
  assert.ok(frames.length >= 1 && frames.every(fr => !(fr.off_add || []).length), JSON.stringify(frames));
});

test('tenth review: /encrypt off stops on a replacement identity even if a warning was already showing', async () => {
  const f = offFixture();
  f.run(`E2E.trustStore[${K('bob')}] = { fingerprint: 'fp-old', keyChanged: true, pendingFingerprint: 'fp-new' };`);
  f.context.__duringLoad = () => f.run(`E2E.trustStore[${K('bob')}] = { fingerprint: 'fp-new' }`);
  f.context.__args = ['off', 'bob'];
  await f.run(`handleEncryptCommand(__args, '${NET}', 'bob')`);
  assert.match(f.notices.join('\n'), /identity changed while encryption was being turned off/);
  assert.deepEqual(f.sends.filter(s => s.type === 'e2e_set_dm_policy' && s.off_add?.length), []);
});

test('tenth review: a stored session is matched in both fingerprint formats', async () => {
  const f = offFixture();
  f.run(`E2E.trustStore[${K('bob')}] = { fingerprint: 'legacy-pin' };
    e2ePinMatchesIdentity = async (pin, dh, sg) => pin === 'legacy-pin' && dh === 'dh' && sg === 'sg';
    computeIdentityFingerprint = async () => 'v2-format-of-the-same-keys';
    _e2eCloseSessionSlot = async (k, partner, gen, disposition) => (await disposition({ theirIdentityPub: 'dh', theirSignPub: 'sg' })) === 'close';`);
  f.context.__args = ['off', 'bob'];
  await f.run(`handleEncryptCommand(__args, '${NET}', 'bob')`);
  assert.ok(!f.notices.some(n => /belongs to another encryption identity/.test(n)), f.notices.join('\n'));
  assert.equal(f.run(`E2E.state.dm[${K('bob')}].on`), 0);
});

const okSave = `e2eSaveState = () => { const p = Promise.resolve(true); E2E._stateSaving = p; p.then(() => { if (E2E._stateSaving === p) E2E._stateSaving = null; }); return p; }`;

test('eleventh review: an unsaved /encrypt off is held back from the moment a new socket opens', () => {
  const f = account();
  f.context.__sent = [];
  f.run(`E2E._dmPolicyPending = null; wsend = () => false; e2eSetDmPolicy({ off_add: [${K('bob')}] });
    e2eSocketChanged();                                                  // app.js: new socket, not signed in yet
    wsend = fr => { __sent.push(JSON.parse(JSON.stringify(fr))); return true; };
    e2eSetDmEncryption(false);`);
  const frames = f.context.__sent.filter(s => s.type === 'e2e_set_dm_policy');
  assert.ok(frames.length >= 1 && frames.every(fr => !(fr.off_add || []).length), JSON.stringify(frames));
});

test('eleventh review: "send normally" is tied to the identity it was chosen for', async () => {
  const f = account();
  f.run(okSave);
  f.run(`E2E.trustStore[${K('bob')}] = { fingerprint: 'fp-old' }; E2E.state.dm[${K('bob')}] = { on: 1, n: 2 };`);
  f.context.__args = ['peer-off', 'bob'];
  await f.run(`handleEncryptCommand(__args, '${NET}', 'bob')`);
  assert.equal(JSON.parse(f.dm('bob')).pf, 'fp-old');
  f.policy({ enabled: true, asked: true, explicit: [key('carol')], plain: [key('bob')], off: [] });
  assert.equal(f.gated('bob'), true, 'sent normally while it is the same identity');
  f.run(`E2E.trustStore[${K('bob')}] = { fingerprint: 'fp-new' };`);   // a replacement accepted elsewhere
  assert.equal(f.gated('bob'), false, 'not for a replacement identity');
});

test('eleventh review: a failed "send normally" save is undone, and a retry works', async () => {
  const f = account();
  f.run(`e2eSaveState = () => (E2E._stateSaving = Promise.resolve(false)); E2E.state.dm[${K('bob')}] = { on: 1, n: 2 };`);
  f.context.__args = ['peer-off', 'bob'];
  await f.run(`handleEncryptCommand(__args, '${NET}', 'bob')`);
  assert.equal(JSON.parse(f.dm('bob')).po, undefined, 'undone');
  f.run(okSave);
  await f.run(`handleEncryptCommand(__args, '${NET}', 'bob')`);
  assert.equal(JSON.parse(f.dm('bob')).po, 1);
  assert.ok(f.sends.some(s => s.type === 'e2e_set_dm_policy' && (s.plain_add || []).includes(key('bob'))));
});

test('twelfth review: "send normally" from How to fix stays encrypted if the identity changed after its question', async () => {
  const f = account();
  f.run(okSave);
  f.run(`E2E.trustStore[${K('bob')}] = { fingerprint: 'fp-new' }; E2E.state.dm[${K('bob')}] = { on: 1, n: 2 };
    E2E._peerOffApproved = { cid: '${NET}', nick: 'bob', fp: 'fp-old', at: Date.now() };`);
  f.context.__args = ['peer-off', 'bob'];
  await f.run(`handleEncryptCommand(__args, '${NET}', 'bob')`);
  assert.equal(JSON.parse(f.dm('bob')).po, undefined);
  assert.ok(!f.sends.some(s => s.type === 'e2e_set_dm_policy' && (s.plain_add || []).length));
});

test('twelfth review: after a reconnect a "send normally" for another identity is not sent again', async () => {
  const f = account();
  f.context.__sent = [];
  f.run(`E2E._dmPolicyPending = null; wsend = () => false; e2eSetDmPolicy({ plain_add: [${K('bob')}], plain_confirmed: true });
    wsend = fr => { __sent.push(JSON.parse(JSON.stringify(fr))); return true; }; E2E._resyncPending = true;`);
  f.policy({ enabled: true, asked: true, explicit: [key('carol')], plain: [], off: [] });
  // Reloaded settings: the choice was for fp-old; bob's identity is fp-new now.
  f.run(`E2E.state.dm[${K('bob')}] = { on: 1, po: 1, pt: 1, pf: 'fp-old', n: 4 }; E2E.trustStore[${K('bob')}] = { fingerprint: 'fp-new' };
    E2E._resyncPending = false; E2E._resyncTicket = 9; _e2eResyncDone(9);`);
  await f.tick(10);
  assert.ok(!f.context.__sent.some(s => s.type === 'e2e_set_dm_policy' && (s.plain_add || []).length), JSON.stringify(f.context.__sent));
});

test('twelfth review: a failed "send normally" save brings back the earlier choice', async () => {
  const f = account();
  f.run(`e2eSaveState = () => (E2E._stateSaving = Promise.resolve(false));
    E2E.trustStore[${K('bob')}] = { fingerprint: 'fp-new' };
    E2E.state.dm[${K('bob')}] = { on: 1, po: 1, pt: 5, pf: 'fp-old', n: 3 };`);
  f.context.__args = ['peer-off', 'bob'];
  await f.run(`handleEncryptCommand(__args, '${NET}', 'bob')`);
  assert.equal(JSON.parse(f.dm('bob')).pf, 'fp-old', 'the earlier entry is back');
  assert.equal(f.gated('bob'), false, 'and it does not count for the new identity');
});
