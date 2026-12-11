// Round 2, T3: the live opt-in matrix's intermittent "the message is held with that line"
// (alice's message to frank, a chat she encrypted on purpose, held without its reason).
// Cause: when the browser's storage failed during a re-check of the encryption settings (a
// phone bringing the app back; the matrix's step 5c), the verified pin record was saved later
// (_e2ePinSaveLater, up to five tries over 30 s). If the page had saved its settings in the
// meantime (which writes a newer pin record), that late try found the newer record ('stale')
// and started a whole new re-check of the settings, seconds after everything had settled.
// Every message sent during that re-check was held ("Checking encryption settings…", then
// "Your draft is still here. Press Send to try again.", no reason) until Send was pressed
// again; the matrix's sends to erin (step 6) and frank (step 7) timed out on it.
// Now a late try that finds the record this page itself saved (exactly the settings it holds)
// stops there; a newer record from elsewhere still re-checks as before.
// Loads static/e2e.js into a vm with an in-memory browser storage; no servers.
// Usage: node scripts/test-e2e-fb2-T3.mjs   (E2E_JS=… runs it against another copy)
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import vm from 'node:vm';

const engine = readFileSync(process.env.E2E_JS || new URL('../static/e2e.js', import.meta.url), 'utf8');
const NET = '0f7e3c1a-1111-4222-8333-944455556666';
const key = nick => `@${NET}:${nick}`;
const K = JSON.stringify;

// Alice's page after the re-check whose pin save failed (storage down): settings at seq 5,
// a late save of that pin record pending. `storageUp` decides whether storage answers again.
function fixture({ storageUp = true } = {}) {
  const timers = [], idb = new Map();
  const context = vm.createContext({
    TextEncoder, TextDecoder, atob, btoa, console, crypto: globalThis.crypto, performance,
    localStorage: { getItem: () => null, setItem() {}, removeItem() {} },
    setTimeout: (fn, ms) => { timers.push({ fn, ms }); return timers.length; }, clearTimeout() {},
    currentUser: 'alice', networks: [{ config: { id: NET }, connected: true }], wsend: () => true,
    document: { getElementById: () => null, querySelectorAll: () => [] },
  });
  context.window = context;
  context.__idb = idb;
  context.__storage = { up: storageUp };
  const run = code => vm.runInContext(code, context);
  run(engine);
  // The browser's storage (IndexedDB) as the engine uses it: one object store, transactions
  // that a caller can abort; down → every operation fails.
  run(`_e2eIdbOp = async (_mode, fn) => {
    if (!__storage.up) throw new Error('Connection to Indexed Database server lost');
    const queue = []; let aborted = false;
    const store = { get(k) { const r = {}; queue.push(() => { r.result = __idb.get(k); r.onsuccess?.(); }); return r; },
      put(v, k) { queue.push(() => { if (!aborted) __idb.set(k, v); }); }, transaction: { abort() { aborted = true; } } };
    const req = fn(store);
    while (queue.length) queue.shift()();
    if (aborted) throw Object.assign(new Error('aborted'), { intentional: true });
    return req?.result;
  };
  E2E.keyReady = true; E2E.identityReady = true; E2E._vaultUp = true; E2E._bootPhase = 'ready'; E2E._krReceived = true;
  E2E.state = { v: 1, seq: 5, idfp: 'f'.repeat(64), trust: {}, dm: {}, ch: {} };
  e2eOnDmPolicy({ enabled: true, asked: true, explicit: [${K(key('frank'))}], plain: [${K(key('frank'))}] });`);
  context.__pin = { digest: 'd'.repeat(64), gen: 0 };
  timers.length = 0;   // (only the late save below is driven by this test)
  run(`__late = { checkpoint: _e2eStateCheckpoint(E2E.state) };
    _e2ePinSaveLater('alice', __pin, __pin, __late.checkpoint, E2E._lockGen);`);
  for (const t of timers) t.late = true;
  return {
    run, idb, timers,
    // The page saves its settings (e2eSaveState: seq + 1, and the pin record with it).
    saveSettings: () => run(`E2E.state.seq++; __idb.set('pin:alice', { ...__pin, checkpoint: _e2eStateCheckpoint(E2E.state) })`),
    // Another tab of this browser saved newer settings than this page holds.
    otherTabSaved: () => run(`__idb.set('pin:alice', { ...__pin, checkpoint: { ..._e2eStateCheckpoint(E2E.state), seq: E2E.state.seq + 3 } })`),
    // The pending late save of the pin record runs.
    lateTry: async () => {
      const i = timers.findIndex(t => t.late);
      assert.ok(i >= 0, 'a late save is pending');
      const [t] = timers.splice(i, 1);
      await t.fn();
    },
    recheck: () => run('E2E._resyncPending === true'),
    held: () => !!run(`e2eTargetState('frank', { conn_id: ${K(NET)} }).discovery`),
  };
}

test('a late pin save that finds the record this page saved itself starts no new re-check', async () => {
  const f = fixture();
  f.saveSettings();
  assert.equal(f.held(), false);
  await f.lateTry();
  assert.equal(f.recheck(), false, 'no re-check of the settings: this page holds exactly these');
  assert.equal(f.held(), false, 'a message to frank (encrypted on purpose) is not held "while the settings are re-checked"');
  assert.equal(f.timers.filter(t => t.late || t.ms === 1500).length, 0, 'nothing more is scheduled');
  assert.equal(f.idb.get('pin:alice').checkpoint.seq, 6, 'the newer record stays');
});

test('a newer record from elsewhere (another tab) still re-checks the settings', async () => {
  const f = fixture();
  f.saveSettings();
  f.otherTabSaved();
  await f.lateTry();
  assert.equal(f.recheck(), true, 're-checked: newer settings to load');
  assert.equal(f.held(), true, 'and sends wait for it, as before');
});

test('when the record cannot be read back, it re-checks as before', async () => {
  const f = fixture();
  f.saveSettings();
  // Storage answers the save (stale) but not the read that follows.
  f.run(`{ const save = _e2eSaveKeyringPinEx; _e2eSaveKeyringPinEx = async (...a) => { const r = await save(...a); __storage.up = false; return r; }; }`);
  await f.lateTry();
  assert.equal(f.recheck(), true);
});

test('another tab changed the recovery code meanwhile (same settings, another keyring): it re-checks', async () => {
  const f = fixture();
  f.saveSettings();
  // The record turns into the other keyring's between the save (stale) and the read.
  f.run(`{ const save = _e2eSaveKeyringPinEx; _e2eSaveKeyringPinEx = async (...a) => { const r = await save(...a);
    __idb.set('pin:alice', { ...__idb.get('pin:alice'), digest: 'e'.repeat(64) }); return r; }; }`);
  await f.lateTry();
  assert.equal(f.recheck(), true, 'the re-check that finds the changed keyring still runs');
});

test('storage still down: the late save is tried again, nothing re-checked yet', async () => {
  const f = fixture({ storageUp: false });
  await f.lateTry();
  assert.equal(f.recheck(), false);
  assert.deepEqual(f.timers.map(t => t.ms), [4000], 'tried again later');
});
