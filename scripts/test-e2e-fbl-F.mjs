// FBL group F (FBL-7-1 / FBL-7-2 / FBL-7-3), browser side: the terminal client, MCP tools,
// bots and perform commands send through the server with no encryption of their own, and
// the server could not know which chats this account's own (sealed) settings, nick links
// and holds treat as encrypted. An unlocked page now tells it ("e2e_guard_names"); the
// server side of the same findings is tested in Rust (src/irc/tests/fbl_f.rs,
// src/e2e_guard.rs). Usage: node scripts/test-e2e-fbl-F.mjs [path/to/e2e.js]
// Against the release before the fix every test fails: the page never reports anything.
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import vm from 'node:vm';

const engine = readFileSync(process.argv[2] || new URL('../static/e2e.js', import.meta.url), 'utf8');
const NET = '0f7e3c1a-1111-4222-8333-944455556666';
const OTHER = '0f7e3c1a-1111-4222-8333-000000000000';
const key = (nick, net = NET) => `@${net}:${nick}`;

// A page with encryption unlocked and loaded (`ready: false`: still locked). Timers are
// collected, not run: `tick()` runs the ones due within `ms` of the page's clock.
function fixture({ dm = {}, ch = {}, ready = true } = {}) {
  const store = new Map(), sends = [], timers = [];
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
    sysMsg: () => {},
    updateE2EIndicator: () => {},
  });
  context.window = context;
  const run = code => vm.runInContext(code, context);
  run(engine);
  context.__state = { v: 1, seq: 3, idfp: 'x', trust: {}, ch, dm };
  run(`E2E.state = __state; E2E._dmPolicyPending = null; E2E._krReceived = true;
       E2E._serverHints = { peers: [], channels: [], disabledPsk: [], migrated: true };`);
  if (ready) run(`E2E.keyReady = true; E2E.identityReady = true; E2E._bootPhase = 'ready'; E2E._booting = false;`);
  const policy = ev => { context.__ev = ev; run('e2eOnDmPolicy(__ev)'); };
  // Runs the timers that come due within `ms`, in order, letting promises settle between them.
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
  // Any E2E traffic of the page (here: asking for the channel key list, as every unlock does).
  const traffic = () => run(`void _e2eWs({ type: 'e2e_list_channel_keys' })`);
  const reports = () => sends.filter(s => s.type === 'e2e_guard_names');
  const session = nick => run(`E2E.dmSessions[${JSON.stringify(key(nick))}] = { CKs: 'x', DHr: 'y', theirIdentityPub: 'dh', theirSignPub: 'sg' };
    E2E.trustStore[${JSON.stringify(key(nick))}] = { fingerprint: 'fp-${nick}' };
    E2E._sessFp = E2E._sessFp || {};`);
  return { run, policy, tick, traffic, reports, sends, session, context, localStorage };
}
const last = f => f.reports().at(-1);

test('FBL-7-2: a chat encrypted on purpose that has no session yet is reported', async () => {
  const f = fixture({ dm: { [key('erin')]: { x: 1, n: 1 } } });
  f.policy({ enabled: false, asked: true, explicit: [], plain: [] });
  f.traffic();
  await f.tick(2000);
  assert.equal(f.reports().length, 1, 'the page reports what it protects after unlock');
  const r = last(f);
  assert.match(r.device, /^[0-9a-f]{32}$/);
  assert.deepEqual(r.peers, [key('erin')]);
  assert.deepEqual([r.channels, r.local], [[], []]);
});

test('FBL-7-3: a saved chat stays reported while only the server\'s file says "off", and after the owner\'s own "off" (auto-encrypt); /encrypt off leaves it out', async () => {
  const f = fixture({ dm: { [key('bob')]: { on: 1, n: 2 }, [key('carol')]: { on: 1, x: 1, n: 2 }, [key('dave')]: { on: 0, n: 4 } } });
  // The server's policy file says the account keeps encryption off and marks bob as plain: unauthenticated.
  f.policy({ enabled: false, asked: true, explicit: [], plain: [key('bob')] });
  f.traffic();
  await f.tick(2000);
  assert.deepEqual(last(f).peers, [key('bob'), key('carol')], 'kept encrypted by the account\'s own settings; dave was turned off');
  // The owner turns auto-encrypt off on this unlocked page: that changes only how chats start,
  // so bob stays encrypted (and reported), like carol, who was encrypted on purpose.
  f.policy({ enabled: true, asked: true, explicit: [], plain: [] });
  f.run('e2eSetDmEncryption(false)');
  f.policy({ enabled: false, asked: true, explicit: [], plain: [] });
  await f.tick(31000);
  assert.deepEqual(last(f).peers, [key('bob'), key('carol')]);
  // /encrypt off bob: he leaves the report.
  f.run(`E2E.state.dm[${JSON.stringify(key('bob'))}] = { on: 0, n: 9 }; e2eMarkDmExplicit(${JSON.stringify(key('bob'))}, false);`);
  await f.tick(31000);
  assert.equal(f.reports().length, 2, 'the change is reported (within half a minute at the latest)');
  assert.deepEqual(last(f).peers, [key('carol')]);
});

test('FBL-7-1: a nick this device links to an encrypted chat is reported as this device\'s own name', async () => {
  const f = fixture({ dm: { [key('bob')]: { on: 1, n: 2 } } });
  f.policy({ enabled: true, asked: true, explicit: [], plain: [] });
  f.session('bob');
  f.traffic();
  await f.tick(2000);
  assert.deepEqual([last(f).peers, last(f).local], [[key('bob')], []]);
  // bob is now bob|away (the link is this device's own knowledge: localStorage only).
  f.run(`_e2eSetAlias(${JSON.stringify(key('bob|away'))}, ${JSON.stringify(key('bob'))})`);
  assert.equal(f.run(`_e2eDmKey('bob|away', '${NET}')`), key('bob'), 'the page itself encrypts to the linked nick');
  // No E2E traffic follows a nick change: the page looks again by itself.
  await f.tick(31000);
  assert.equal(f.reports().length, 2);
  assert.deepEqual([last(f).peers, last(f).local], [[key('bob')], [key('bob|away')]]);
  // The link ends for good (the chat is turned off): both names leave the report.
  f.run(`E2E.state.dm[${JSON.stringify(key('bob'))}] = { on: 0, n: 3 }; delete E2E.dmSessions[${JSON.stringify(key('bob'))}]; delete E2E.trustStore[${JSON.stringify(key('bob'))}];`);
  await f.tick(31000);
  assert.deepEqual([last(f).peers, last(f).local], [[], []]);
});

test('shared-key channels of the settings are reported, also when the server no longer lists their key', async () => {
  const f = fixture({ ch: { [key('#sec')]: { on: 1, g: 1 }, '#old': { on: 1, g: 1 }, [key('#left')]: { on: 0, g: 2 } } });
  f.policy({ enabled: true, asked: true, explicit: [], plain: [] });
  f.run(`E2E.channelKeys[${JSON.stringify(key('#live', OTHER))}] = {};`);
  f.traffic();
  await f.tick(2000);
  assert.deepEqual(last(f).channels, ['#old', key('#live', OTHER), key('#sec')].sort());
});

test('the report is sent once and again only when it changes; nothing while encryption is locked', async () => {
  const f = fixture({ dm: { [key('erin')]: { x: 1, n: 1 } } });
  f.policy({ enabled: true, asked: true, explicit: [], plain: [] });
  f.traffic();
  await f.tick(2000);
  f.traffic(); f.traffic();
  await f.tick(120000);
  assert.equal(f.reports().length, 1, 'unchanged: not sent again');
  f.run(`e2eMarkDmExplicit(${JSON.stringify(key('frank'))}, true)`);
  await f.tick(2000);
  assert.equal(f.reports().length, 2, 'sent soon after the change');
  assert.deepEqual(last(f).peers, [key('erin'), key('frank')]);
  assert.equal(last(f).device, f.reports()[0].device, 'the same device id');
  // A long-open page refreshes its report a few times a day (the server ages device lists).
  await f.tick(7 * 3600 * 1000);
  assert.equal(f.reports().length, 3);
  // Locked: the page can't read its settings and says nothing (the server keeps what it has).
  const locked = fixture({ dm: { [key('erin')]: { x: 1, n: 1 } }, ready: false });
  locked.policy({ enabled: true, asked: true, explicit: [], plain: [] });
  locked.traffic();
  await locked.tick(120000);
  assert.equal(locked.reports().length, 0);
  // Loading the file alone starts nothing and sends nothing.
  const idle = fixture();
  await idle.tick(120000);
  assert.equal(idle.sends.length, 0);
});

test('names are well-formed chat keys: no account record, no internal slots, nothing with spaces', async () => {
  const f = fixture({ dm: { '*acct': { off: 0, t: 1, n: 1 }, [key('erin')]: { x: 1, n: 1 }, 'legacy': { on: 1, n: 1 }, [key('#chan')]: { on: 1, n: 1 } } });
  f.policy({ enabled: true, asked: true, explicit: ['frank', 'a b'], plain: [] });
  f.run(`E2E._serverHints.peers = ['__state__', ${JSON.stringify(key('gina'))}];`);
  f.traffic();
  await f.tick(2000);
  const r = last(f);
  assert.deepEqual(r.peers, [key('erin'), key('gina'), 'frank', 'legacy'].sort());
  for (const name of [...r.peers, ...r.local, ...r.channels]) assert.match(name, /^\S+$/);
});

test('a contact whose identity is pinned (no saved session yet) is reported, unless turned off', async () => {
  // Fourth audit: without it, the terminal client, MCP and bots could write to such a contact in clear.
  const f = fixture({ dm: { [key('ida')]: { on: 0, n: 3 } } });
  f.policy({ enabled: false, asked: true, explicit: [], plain: [] });
  f.run(`E2E.trustStore[${JSON.stringify(key('zed'))}] = { fingerprint: 'fp-zed' };
         E2E.trustStore[${JSON.stringify(key('ida'))}] = { fingerprint: 'fp-ida' };`);
  f.traffic();
  await f.tick(2000);
  assert.ok(last(f).peers.includes(key('zed')), JSON.stringify(last(f)));
  assert.ok(!last(f).peers.includes(key('ida')), 'turned off: not held');
});
