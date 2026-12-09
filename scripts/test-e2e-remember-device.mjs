// Source-only positive tests; the VM uses disposable keys and a small transaction fixture.
import assert from 'node:assert/strict';
import { webcrypto } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import vm from 'node:vm';

const source = readFileSync(new URL('../static/e2e.js', import.meta.url), 'utf8');
function fixture() {
  const user = 'disposable';
  const records = new Map();
  const pin = {digest:'test-pin', previous:false, checkpoint:{idfp:'own', generation:1, seq:8}};
  const state = { keyReady:true, _vaultUp:true, _bootPhase:'ready', _lockGen:0, _rememberPin:pin.digest };
  records.set('pin:' + user, pin);
  // DSE-3-2: remembering registers the browser with the server's list first.
  const sent = [];
  const ctx = vm.createContext({ E2E:state, _e2eUser:()=>user, _e2eBcPost:()=>{}, crypto:webcrypto, btoa,
    _e2eReq:async msg=>{ sent.push(msg); return {type:'e2e_device_status', id:msg.id, ok:true}; },
    _e2eWs:async msg=>{ sent.push(msg); return true; }, _e2eOwnRevokes:new Set(),
    E2E_DEVICE_KEY_TIMEOUT_MS:1000, _e2eBootStale:gen=>gen!==state._lockGen,
    _e2eIdbOp:async (_, fn) => {
      const queue = [];
      const req = fn({
        get(key) { const r = {}; queue.push(() => { r.result=records.get(key); r.onsuccess?.(); }); return r; },
        put(value,key) { queue.push(() => records.set(key,structuredClone(value))); },
        delete(key) { queue.push(() => records.delete(key)); },
      });
      for (const job of queue) job();
      return req?.result;
    },
  });
  const load = name => {
    const start = source.search(new RegExp(`^(?:async )?function ${name}\\(`, 'm'));
    assert.notEqual(start, -1, name);
    const line = source.slice(start, source.indexOf('\n', start));
    vm.runInContext(line.endsWith(' }') ? line : source.slice(start, source.indexOf('\n}',start)+2),ctx);
  };
  for (const name of ['_e2eIdbGetKey','_e2eRememberRecord','bytesToBase64','_e2eNewDeviceId','_e2eDeviceLabel']) load(name);
  return {user, state, records, pin, ctx, load, sent};
}
const makeKey = () => webcrypto.subtle.generateKey({name:'AES-GCM',length:256},false,['encrypt','decrypt']);

test('unconsented upgrade cache is continuity evidence, not available for automatic unlock', async () => {
  const {user, records, ctx} = fixture();
  records.set('m:' + user, {v:3,k:await makeKey()});
  assert.equal(await ctx._e2eIdbGetKey(user), null);
  assert.equal((await ctx._e2eIdbGetKey(user,true,true)).k.extractable, false);
});

test('memory-only boot writes no key and retires the old cache only after final continuity is pinned', async () => {
  const {user, records, pin, ctx, load} = fixture();
  load('_e2eRetireUnconsentedKey');
  assert.equal(await ctx._e2eRetireUnconsentedKey(user,pin.digest,0), true);
  assert.deepEqual([...records.keys()], ['pin:' + user]);
  records.set('m:' + user, {v:3,k:await makeKey()});
  assert.equal(await ctx._e2eRetireUnconsentedKey(user,'different-pin',0), false);
  assert.equal(records.has('m:' + user), true);
  assert.equal(await ctx._e2eRetireUnconsentedKey(user,pin.digest,0), true);
  assert.equal(records.has('m:' + user), false);
  assert.deepEqual(records.get('pin:' + user),pin);
});

// r2 (DSE-3-2): remembering now asks for the recovery code once (the saved copy is sealed
// from the raw master key) and stores { v:4, dev, l, w }, opened with the server's secret.
test('explicit remembering survives reload; forgetting removes only the account key', async () => {
  const {user, state, records, pin, ctx, load, sent} = fixture();
  for (const name of ['_e2eRememberContext','e2eSetRememberDevice','_e2eDeleteRememberedKey','_e2eRetireUnconsentedKey',
    '_e2eRawMasterFromCode','_e2eRememberWithRaw','_e2eRememberContextBytes','_e2eRememberKek','_e2eSealRemembered',
    '_e2eUnsealRemembered','_e2eUnwrapKeyring','_e2eWrapKeyring','_e2eKringParse','_e2eKringValid','_e2eRecoveryKek',
    '_e2eGcmEnc','_e2eGcmDec','_e2eImportAesKey','_e2eKeyringCheck','_e2eMasterMatchesCheck','_e2eSha256Hex',
    'base64ToBytes','concat',
    // r2fx: the raw key is held encrypted until sealing (L-1); forgets are queued until confirmed (L-5).
    '_e2eHoldRaw','_e2eUseHeldRaw','_e2eDropHeld','_e2eQueueRevoke','_e2eFlushRevokes','_e2eRevokeQueue','_e2eSetRevokeQueue',
    '_e2eRevokeQueueKey','_e2eNoteOwnRevoke','_e2eOwnRevokeMap','_e2eOwnRevokeKey','_e2eLsGet','_e2eLsSet','_e2eLsDel']) load(name);
  vm.runInContext(`const E2E_KEYRING_PREFIX = 'e2k3.'; const E2E_OWN_REVOKE_TTL_MS = 86400000, E2E_OWN_REVOKE_MAX = 64;
    const _e2eRevokeQueueMem = new Map();`, ctx);
  Object.assign(ctx, {TextEncoder, TextDecoder, atob, _e2eToast:()=>{}});
  const master = webcrypto.getRandomValues(new Uint8Array(32)), code = 'A'.repeat(43);
  const keyring = await ctx._e2eWrapKeyring(master, null, code, user);
  pin.digest = await ctx._e2eSha256Hex(keyring); state._rememberPin = pin.digest;
  state.e2eEncKey = await ctx._e2eImportAesKey(master);
  const secret = Buffer.from(webcrypto.getRandomValues(new Uint8Array(32))).toString('base64');
  ctx._e2eReq = async msg => { sent.push(msg); return msg.type === 'e2e_load_keyring' ? {blob:keyring}
    : {type:'e2e_device_status', id:msg.id, ok:true, secret}; };
  ctx._e2ePrompt = async () => code;
  const sibling = {v:3,k:await makeKey(),optIn:true};
  records.set('m:other-account',sibling);
  assert.equal(await ctx.e2eSetRememberDevice(true),true);
  assert.equal(await ctx._e2eRetireUnconsentedKey(user,pin.digest,0),true);
  const cached = await ctx._e2eIdbGetKey(user);
  assert.equal(cached.v, 4);
  assert.equal(cached.k, undefined, 'no usable key is stored');
  assert.equal(cached.l.extractable,false);
  const register = sent.find(m => m.type === 'e2e_device_register');
  assert.equal(cached.dev, register.id, 'the saved key carries its registered id');
  const k = await ctx._e2eUnsealRemembered(cached, secret, user);
  assert.equal(k.extractable,false);
  const iv = webcrypto.getRandomValues(new Uint8Array(12));
  const body = new Uint8Array([1,2,3]);
  const cipher = await webcrypto.subtle.encrypt({name:'AES-GCM',iv},state.e2eEncKey,body);
  assert.deepEqual(new Uint8Array(await webcrypto.subtle.decrypt({name:'AES-GCM',iv},k,cipher)),body);
  assert.equal(await ctx.e2eSetRememberDevice(false),true);
  assert.equal(await ctx._e2eIdbGetKey(user),null);
  assert.deepEqual(records.get('pin:' + user),pin);
  assert.equal(records.get('m:other-account'),sibling);
});

test('an unavailable or transitional checkpoint cannot authorize remembering', async () => {
  const {user,state,records, pin,ctx,load}=fixture();
  for (const name of ['_e2eRememberContext','e2eSetRememberDevice']) load(name);
  state.e2eEncKey=await makeKey();
  records.set('pin:' + user,{...pin,previous:true});
  assert.equal(await ctx.e2eSetRememberDevice(true),false);
  assert.equal(records.has('m:' + user),false);
});
