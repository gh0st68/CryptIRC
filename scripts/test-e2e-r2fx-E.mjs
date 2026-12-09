// R2FX-E (FINAL-LIVE-R2 P2): a lost line of a key exchange offer must not leave an encrypted
// message waiting without a word on either side.
// Root cause of the loss (fixed on the server, src/main.rs WsCommandBudget, Rust tests
// r2fx_e_ws_budget_tests): the per-socket command budget dropped commands over 40 a second
// silently, and a Signal setup's burst sometimes pushed the first offer line past it.
// This suite covers the receiving browser: an encrypted message held for an offer that
// never completes shows the "needs a restart" help after a while, and the contact gets the
// fixed "restart" help notice (the existing path). Nothing is sent in clear.
// Loads static/e2e.js into a vm; no servers.
// Usage: node scripts/test-e2e-r2fx-E.mjs   (E2E_JS=… runs it against another copy)
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import vm from 'node:vm';

const engine = readFileSync(process.env.E2E_JS || new URL('../static/e2e.js', import.meta.url), 'utf8');
const NET = '0f7e3c1a-1111-4222-8333-944455556666';
const K = JSON.stringify;
const b64 = bytes => Buffer.from(bytes).toString('base64');

function fixture() {
  const store = new Map();
  const notices = [], sends = [], frames = [], timers = [];
  const localStorage = { getItem: k => store.has(k) ? store.get(k) : null, setItem: (k, v) => store.set(k, String(v)), removeItem: k => store.delete(k) };
  const context = vm.createContext({
    TextEncoder, TextDecoder, atob, btoa, localStorage, console, crypto: globalThis.crypto, performance,
    currentUser: 'bob', sessionToken: 't1', _isServiceNick: () => false, getNick: () => 'bob', active: { conn_id: NET, target: 'status' },
    // Short waits (request retries, the 3 s wait for an offer) run at once; long ones (the
    // watch under test) only when the test lets that time pass (`elapse`).
    setTimeout: (fn, ms = 0) => {
      const t = { fn, ms, done: false };
      timers.push(t);
      if (ms < 10000) t.handle = setTimeout(() => { if (!t.done) { t.done = true; fn(); } }, 0);
      return timers.length;
    },
    clearTimeout: id => { const t = timers[id - 1]; if (t) { t.done = true; clearTimeout(t.handle); } },
    networks: [{ config: { id: NET }, connected: true }], buffers: {},
    getBuf: (c, t) => (context.buffers[`${c}/${String(t).toLowerCase()}`] ||= []),
    wsend: frame => { sends.push(frame); return true; },
    sysMsg: (cid, target, text, kind, extras) => { notices.push({ cid, target, text, extras }); },
    showToast: () => {}, updateE2EIndicator: () => {},
    isIgnored: () => false, getPmSettings: () => ({ enabled: false }), isPmAllowedFor: () => true,
    document: { getElementById: () => null, querySelectorAll: () => [] },
    bk: (c, t) => `${c}/${String(t).toLowerCase()}`, encryptionDeviceLocked: () => false,
  });
  context.window = context;
  const run = code => vm.runInContext(code, context);
  run(engine);
  run(`E2E.state = { v: 1, seq: 3, idfp: 'x', trust: {}, ch: {}, dm: {} };
    E2E.keyReady = true; E2E.identityReady = true; E2E.identityKeys = { dhKeyPair: {}, signKeyPair: {} };
    E2E._bootPhase = 'ready'; E2E._dmPolicyPending = null; E2E._krReceived = true;
    e2eOnDmPolicy({ enabled: true, asked: true, explicit: [], plain: [] });`);
  context.__frames = frames;
  // The server has no saved session with alice (a load answers empty).
  context.__later = fn => setImmediate(fn);
  run(`_e2eWs = async msg => { __frames.push(msg);
      if (msg.type === 'e2e_load_session') __later(() => e2eHandleEvent({ type: 'e2e_session', partner: msg.partner, blob: '', req: msg.req }));
      return true; };
    updateE2EIndicator = () => {};`);
  // Runs the timers that are due (the watch is the only long one here).
  const elapse = async ms => {
    for (const t of timers.filter(t => !t.done && t.ms >= 10000 && t.ms <= ms)) { t.done = true; await t.fn(); }
    for (let i = 0; i < 50; i++) await new Promise(r => setImmediate(r));
  };
  const receive = text => run(`e2eDecryptIncoming('alice', 'bob', ${K(text)}, { conn_id: ${K(NET)}, live: true, kind: 'Privmsg', prefix: 'alice!a@cryptirc.example' })`);
  return { run, notices, sends, frames, timers, receive, elapse, context };
}

// A header split as alice's CryptIRC splits it, and her first encrypted message.
const header = { sender_ik: b64(new Uint8Array(65).fill(4)), sender_sign_ik: b64(new Uint8Array(65).fill(5)),
  ephemeral_pub: b64(new Uint8Array(65).fill(6)), pq_ct: b64(new Uint8Array(1088).fill(7)) };
const whole = btoa(JSON.stringify(header));
const per = Math.ceil(whole.length / 10);
const fragments = Array.from({ length: 10 }, (_, i) => `[e2ex3dh]~py143l~${i + 1}~10~${whole.slice(i * per, (i + 1) * per)}`);
const message = '[e2edm2]' + btoa(JSON.stringify({ h: { d: b64(new Uint8Array(65).fill(9)), p: 0, n: 0 }, c: b64(new Uint8Array(48).fill(1)) }));

test('P2: an offer missing its first line: the message waits, then the chat shows the restart help and alice is told', async () => {
  const f = fixture();
  for (const line of fragments.slice(1)) assert.equal((await f.receive(line)).plaintext, null, 'offer lines are not shown');
  const held = await f.receive(message);
  assert.equal(held.plaintext, '🔐 [encrypted — waiting for the key exchange]');
  assert.equal(f.sends.length, 0, 'nothing is sent while the offer may still come');
  // The pieces stopped arriving long ago (here: 50 s): after the wait, the help.
  f.run(`for (const e of Object.values(E2E._hdrFrags[_e2eDmKey('alice', ${K(NET)})] || {})) { e.t -= 50000; e.last -= 50000; }`);
  await f.elapse(45000);
  const row = f.notices.find(n => n.target === 'alice' && /needs a restart/.test(n.text));
  assert.ok(row, 'the chat says the encrypted chat needs a restart: ' + K(f.notices.map(n => n.text)));
  assert.equal(row.extras?.e2eFixCode, 'session');
  const help = f.sends.filter(s => s.type === 'e2e_send_help');
  assert.deepEqual(help.map(s => [s.conn_id, s.nick, s.code]), [[NET, 'alice', 'restart']], 'alice gets the fixed restart notice once');
  assert.equal(f.sends.filter(s => s.type === 'send').length, 0, 'nothing else goes to IRC, nothing in clear');
  // A second held message does not repeat the notice (one per contact and problem).
  await f.receive(message.replace('AQEB', 'AgIC'));
  await f.elapse(45000);
  assert.equal(f.sends.filter(s => s.type === 'e2e_send_help').length, 1);
});

test('P2: an offer that completes in time, or pieces still arriving, get no help', async () => {
  const f = fixture();
  for (const line of fragments.slice(1)) await f.receive(line);
  await f.receive(message);
  // A session appears meanwhile (the offer completed): nothing to report.
  f.run(`E2E.dmSessions[_e2eDmKey('alice', ${K(NET)})] = { CKs: 1, RK: 1 }`);
  await f.elapse(45000);
  assert.equal(f.sends.length, 0);
  assert.ok(!f.notices.some(n => /needs a restart/.test(n.text)));

  // Pieces still arriving when the wait ends: it waits a little longer first.
  const g = fixture();
  for (const line of fragments.slice(1, 5)) await g.receive(line);
  await g.receive(message);
  const watch = g.timers.find(t => t.ms === 45000 && !t.done);
  assert.ok(watch, 'a watch is armed for the held message');
  g.run(`for (const e of Object.values(E2E._hdrFrags[_e2eDmKey('alice', ${K(NET)})] || {})) e.last = Date.now();`);
  watch.done = true; await watch.fn();
  assert.equal(g.sends.length, 0, 'not while pieces are still arriving');
  await g.elapse(20000);
  assert.deepEqual(g.sends.filter(s => s.type === 'e2e_send_help').map(s => s.code), ['restart'], 'then the help');
});

test('P2: no help while the offer waits for the user (an identity question)', async () => {
  const f = fixture();
  for (const line of fragments.slice(1)) await f.receive(line);
  await f.receive(message);
  f.run(`(E2E._pendingIncomingX3DH ||= Object.create(null))[_e2eDmKey('alice', ${K(NET)})] = { header: {} }`);
  await f.elapse(45000);
  assert.equal(f.sends.length, 0);
});
