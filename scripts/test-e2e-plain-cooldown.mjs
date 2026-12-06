import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import vm from 'node:vm';

const engine = readFileSync(process.argv[2] || new URL('../static/e2e.js', import.meta.url), 'utf8');
const hour = 3600 * 1000;

function fixture() {
  const sends = [];
  const notices = [];
  const timers = new Map();
  let nextTimer = 0;
  let now = 30 * hour;
  const context = vm.createContext({
    TextEncoder, TextDecoder, atob, btoa,
    Date: { now: () => now },
    setTimeout: fn => { timers.set(++nextTimer, fn); return nextTimer; },
    clearTimeout: id => timers.delete(id),
    _isServiceNick: () => false,
    _dmTarget: nick => nick,
    wsend: frame => sends.push(frame),
    sysMsg: (...args) => notices.push(args),
  });
  context.window = context;
  const run = code => vm.runInContext(code, context);
  run(engine);
  const count = name => run(name + '.size');
  return {
    run, count, sends, notices, timers,
    signal: () => context._e2eSignalPeerPlain('net', 'Alice'),
    note: () => context._e2eHandlePeerPlain({}, 'net', 'Alice'),
    advance(hours) {
      now += hours * hour;
      for (const [id, fn] of [...timers]) {
        timers.delete(id);
        fn();
      }
    },
  };
}

test('expired peer records are pruned and the live cooldowns are respected', async () => {
  const f = fixture();
  f.signal(); f.signal();
  await f.note(); await f.note();
  assert.equal(f.sends.length, 1);
  assert.equal(f.notices.length, 1);
  f.advance(6);
  assert.equal(f.count('_e2ePlainSignals'), 0);
  assert.equal(f.count('_e2ePeerPlainNoted'), 1);
  f.signal();
  await f.note();
  assert.equal(f.sends.length, 2);
  assert.equal(f.notices.length, 1);
  f.advance(18);
  assert.equal(f.count('_e2ePeerPlainNoted'), 0);
  assert.equal(f.timers.size, 0);
  await f.note();
  assert.equal(f.notices.length, 2);
});

test('ending the session drops peer metadata and cancels the sweep', async () => {
  const f = fixture();
  f.signal();
  await f.note();
  f.run('e2eOnSessionEnd()');
  assert.equal(f.count('_e2ePlainSignals'), 0);
  assert.equal(f.count('_e2ePeerPlainNoted'), 0);
  assert.equal(f.timers.size, 0);
  f.signal();
  await f.note();
  assert.equal(f.sends.length, 2);
  assert.equal(f.notices.length, 2);
});

for (const teardown of ['e2eOnSessionEnd()', 'e2eOnVaultLocked({deviceOnly:true})']) {
  test(`a pending identity comparison cannot update policy after ${teardown}`, async () => {
    const f = fixture();
    f.run(`
    E2E.trustStore[_e2eDmKey(_e2eK('Alice'), 'net')] = { fingerprint: 'fixture pin' };
    let unlockComparison;
    e2eValidIdentityKeys = () => new Promise(resolve => { unlockComparison = resolve; });
    computeIdentityFingerprint = async () => 'fixture pin';
    let policyWrites = 0;
    e2eSetDmPolicy = () => { policyWrites++; };
    const pendingPeer = _e2eHandlePeerPlain({ identity: ['dh', 'sign'] }, 'net', 'Alice');
    ${teardown};
    unlockComparison(true);
  `);
    await f.run('pendingPeer');
    assert.equal(f.run('policyWrites'), 0);
    assert.equal(f.count('_e2ePeerPlainNoted'), 0);
    assert.equal(f.notices.length, 0);
  });
}
