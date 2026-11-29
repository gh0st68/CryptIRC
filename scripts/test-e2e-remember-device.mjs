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
  const ctx = vm.createContext({ E2E:state, _e2eUser:()=>user, _e2eBcPost:()=>{},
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
  load('_e2eIdbGetKey');
  return {user, state, records, pin, ctx, load};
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

test('explicit remembering survives reload; forgetting removes only the account key', async () => {
  const {user, state, records, pin, ctx, load} = fixture();
  for (const name of ['_e2eRememberContext','e2eSetRememberDevice','_e2eDeleteRememberedKey','_e2eRetireUnconsentedKey']) load(name);
  state.e2eEncKey = await makeKey();
  const sibling = {v:3,k:await makeKey(),optIn:true};
  records.set('m:other-account',sibling);
  assert.equal(await ctx.e2eSetRememberDevice(true),true);
  assert.equal(await ctx._e2eRetireUnconsentedKey(user,pin.digest,0),true);
  const cached = await ctx._e2eIdbGetKey(user);
  assert.equal(cached.k.extractable,false);
  const iv = webcrypto.getRandomValues(new Uint8Array(12));
  const body = new Uint8Array([1,2,3]);
  const cipher = await webcrypto.subtle.encrypt({name:'AES-GCM',iv},state.e2eEncKey,body);
  assert.deepEqual(new Uint8Array(await webcrypto.subtle.decrypt({name:'AES-GCM',iv},cached.k,cipher)),body);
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
