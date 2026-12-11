// Shipped client helpers, disposable WebCrypto material, no server or browser data.
import assert from 'node:assert/strict';
import { webcrypto } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import vm from 'node:vm';

const source = readFileSync(new URL('../static/e2e.js', import.meta.url), 'utf8');
const ctx = vm.createContext({ crypto: webcrypto, TextEncoder, TextDecoder, Uint8Array, atob, btoa });
for (const name of ['E2E_KEYRING_PREFIX','E2E_BLOB_PREFIX','E2E_V2_BLOB','E2E_KEYRING_GEN_MARK']) {
  vm.runInContext(source.match(new RegExp(`^const ${name}\\s*=.*$`, 'm'))[0], ctx);
}
for (const name of ['concat','base64ToBytes','bytesToBase64','_e2eGcmEnc','_e2eGcmDec','_e2eImportAesKey','_e2eKringParse',
  '_e2eKeyringCheck','_e2eMasterMatchesCheck','_e2eSha256Hex','_e2eKeyringGen','_e2eKeyringPin','_e2eKeyringFollows',
  '_e2eEmptyState','_e2eMergeStateInto','_e2eMergeLoadedState','_e2eStateFollows','_e2eStateCheckpoint',
  '_e2eLoadState','_e2eDecodeState','_e2eBlobAAD','_e2eCtxSession']) {
  const start = source.search(new RegExp(`^(?:async )?function ${name}\\(`, 'm'));
  assert.notEqual(start, -1, name);
  const line = source.slice(start, source.indexOf('\n', start));
  vm.runInContext(line.endsWith(' }') ? line : source.slice(start, source.indexOf('\n}', start) + 2), ctx);
}

async function keyring(user, key, previous) {
  const salt = webcrypto.getRandomValues(new Uint8Array(16));
  const check = await ctx._e2eGcmEnc(key, new TextEncoder().encode('CryptIRC-E2E-KEYCHECK-v3'), new TextEncoder().encode(user));
  const wrapped = webcrypto.getRandomValues(new Uint8Array(previous ? 92 : 60));
  return 'e2k3.' + btoa(JSON.stringify({v:3,s:ctx.bytesToBase64(salt),w:ctx.bytesToBase64(wrapped),c:ctx.bytesToBase64(check)}));
}

test('same finalized keyring and same-master finalization preserve device continuity', async () => {
  const user = 'disposable';
  const key = await ctx._e2eImportAesKey(webcrypto.getRandomValues(new Uint8Array(32)));
  const transitional = await ctx._e2eKeyringPin(await keyring(user,key,true));
  const finalized = await ctx._e2eKeyringPin(await keyring(user,key,false));
  assert.equal(await ctx._e2eKeyringFollows(finalized, finalized, key, user), true);
  assert.equal(await ctx._e2eKeyringFollows(transitional, finalized, key, user), true);
  // Policy is monotonic once the existing, supported finalization is complete.
  assert.equal(await ctx._e2eKeyringFollows(finalized, transitional, key, user), false);
});

test('authenticated account snapshots merge without losing device-local identity or pins', () => {
  const server = {v:1,seq:2,idfp:'',trust:{alice:{fp:'a',n:1}},dm:{},ch:{}};
  const local = {v:1,seq:3,idfp:'own',trust:{bob:{fp:'b',n:2}},dm:{bob:{on:1,n:1}},ch:{}};
  const merged = ctx._e2eMergeLoadedState(server,local);
  assert.equal(merged.idfp, 'own');
  assert.equal(merged.seq, 3);
  assert.equal(merged.trust.alice.fp, 'a');
  assert.equal(merged.trust.bob.fp, 'b');
  assert.equal(merged.dm.bob.on, 1);
});

test('an explicit newer identity decision preserves the durable state floor', () => {
  const before = {idfp:'old', generation:2, seq:12};
  const after = {idfp:'new', generation:3, seq:13};
  assert.equal(ctx._e2eStateFollows(before, before), true);
  assert.equal(ctx._e2eStateFollows(before, after), true);
  assert.equal(ctx._e2eStateFollows(after, before), false);
});


test('an authenticated legacy local snapshot is checkpointed under the retained v3 master', async () => {
  const v2 = await ctx._e2eImportAesKey(webcrypto.getRandomValues(new Uint8Array(32)));
  const v3 = await ctx._e2eImportAesKey(webcrypto.getRandomValues(new Uint8Array(32)));
  const state = {v:1,seq:4,idfp:'own',trust:{alice:{fp:'pin',n:1}},dm:{},ch:{}};
  const aad = ctx._e2eBlobAAD(ctx._e2eCtxSession('__state__'), 2);
  const sealed = await ctx._e2eGcmEnc(v2, new TextEncoder().encode(JSON.stringify(state)), aad);
  const dev = {seq:4, st:'e2e2.' + ctx.bytesToBase64(sealed)};
  let written;
  Object.assign(ctx, {
    E2E:{e2eEncKey:v3, trustStore:{}}, _e2eRequestSession:async () => ({blob:''}),
    _e2eBootStale:() => false, _e2eXLock:(_, fn) => fn(), _e2eDev:() => dev,
    _e2eDevSave:() => { written = dev.st; }, _e2eDevKey:() => 'unused',
    _e2eLsGet:() => ({st:written}), _e2eApplyMergedState:() => {},
  });
  assert.equal(await ctx._e2eLoadState(0, ctx._e2eStateCheckpoint(state), true, v2), true);
  assert.match(written, /^e2e3\./);
  const reopened = await ctx._e2eDecodeState(written, v3);
  assert.equal(reopened.idfp, state.idfp);
  assert.equal(reopened.trust.alice.fp, state.trust.alice.fp);
});
