// Defensive source invariant only: do not exercise rejected traffic or replay data.
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';

const source = readFileSync(new URL('../static/e2e.js', import.meta.url), 'utf8');
const start = source.indexOf('async function channelDecryptEx(');
assert.notEqual(start, -1);
const body = source.slice(start, source.indexOf('\n}', start) + 2);

test('network-derived self labels never exempt live PSK admission', () => {
  assert.doesNotMatch(body, /opts\.self\b/);
  assert.match(body, /const account = live \? _e2eUser\(\) : '';/);
  assert.match(body, /await _e2ePskAdmitLive\(id,env\.t,liveCurrent\)/);
});
