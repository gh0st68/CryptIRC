// Fixes from the independent review of the DSE fixes. Usage: node scripts/test-e2e-dse-review.mjs [e2e.js]
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import vm from 'node:vm';

const engine = readFileSync(process.argv[2] || new URL('../static/e2e.js', import.meta.url), 'utf8');
function load() {
  const context = vm.createContext({ TextEncoder, TextDecoder, atob, btoa, console, setTimeout: () => 0, clearTimeout: () => {} });
  context.window = context;
  vm.runInContext(engine, context);
  return code => vm.runInContext(code, context);
}
const eph = c => '04' + c.repeat(80);

// Review finding 4: while this device's own restart waits (simultaneous start), only the real
// alternate offer of the session may be read again, never an earlier session's offer.
test('a replayed offer of an earlier session is refused even during a simultaneous start', () => {
  const run = load();
  run(`globalThis.__k = '@0f7e3c1a-1111-4222-8333-944455556666:bob';
    globalThis.__s = { establishEph: '${eph('c')}', priorEstablishEphs: ['${eph('a')}', '${eph('b')}'], glareEphs: ['${eph('b')}'] };`);
  assert.equal(run(`_e2eOfferSpent(__k, __s, { ephemeral_pub: '${eph('a')}' }, true)`), true, 'an older session\'s offer stays spent');
  assert.equal(run(`_e2eOfferSpent(__k, __s, { ephemeral_pub: '${eph('b')}' }, true)`), false, 'the recorded alternate may be read');
  assert.equal(run(`_e2eOfferSpent(__k, __s, { ephemeral_pub: '${eph('b')}' }, false)`), true, 'only with allowAlternate');
  // FBL-11-2: not while this page still holds that side session (it reads the rest of the
  // flight itself; rebuilding it from the offer re-opened lines it had already shown).
  run(`E2E._glareAlt = { [__k]: { establishEph: '${eph('d')}' } }; __s.priorEstablishEphs.push('${eph('d')}');`);
  assert.equal(run(`_e2eOfferSpent(__k, __s, { ephemeral_pub: '${eph('d')}' }, true)`), true, 'the alternate held in memory is not built again');
  run(`E2E._glareAlt = { [__k]: { establishEph: '${eph('b')}' } };`);
  assert.equal(run(`_e2eOfferSpent(__k, __s, { ephemeral_pub: '${eph('b')}' }, true)`), true, 'also when it is recorded in glareEphs');
});
