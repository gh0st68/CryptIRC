// Disposable keyrings and settings; no network or existing browser data.
import assert from 'node:assert/strict';
import { webcrypto } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import vm from 'node:vm';

const source = readFileSync(new URL('../static/e2e.js', import.meta.url), 'utf8');
const user = 'legacy-fixture', pass = 'Disposable vault passphrase';
const bytes = n => webcrypto.getRandomValues(new Uint8Array(n));
const enc = new TextEncoder();
const state = {v:1, seq:8, idfp:'own-fixture', trust:{peer:{fp:'verified-fixture',ver:1,n:2}}, dm:{}, ch:{}};

async function fixture(cached) {
  const ctx = vm.createContext({crypto:webcrypto, TextEncoder, TextDecoder, Uint8Array, atob, btoa});
  for (const name of ['E2E_KEYRING_PREFIX','E2E_V2_KEYRING','E2E_BLOB_PREFIX','E2E_V2_BLOB','E2E_KDF_ITER','E2E_KEYRING_GEN_MARK']) {
    vm.runInContext(source.match(new RegExp(`^const ${name}\\s*=.*$`, 'm'))[0], ctx);
  }
  for (const name of ['concat','base64ToBytes','bytesToBase64','_e2eBlobAAD','_e2eCtxSession','_e2eGcmEnc','_e2eGcmDec',
    '_e2eKringParse','_e2eKringValid','_e2eImportAesKey','_e2eDeriveV2Kek','_e2eUnwrapV2Keyring','_e2eUnwrapKeyring',
    '_e2eRecoveryKek','_e2eWrapKeyring','_e2eMasterMatchesCheck','_e2eKeyringCheck','_e2eMatchesV2Master','_e2eKeyringPin','_e2eKeyringFollows',
    '_e2eSha256Hex','_e2eIdbGetKey','_e2eOpenKeys','_e2eDecodeState','_e2eStateCheckpoint','_e2eStateFollows',
    '_e2eEmptyState','_e2eMergeStateInto','_e2eMergeLoadedState','_e2eLoadState','_e2eDropHeld',
    '_e2eKeyringGen','_e2eKeyChangeOffered','_e2eCount']) {   // helpers the functions above call since FBL-3-4
    const start = source.search(new RegExp(`^(?:async )?function ${name}\\(`, 'm'));
    assert.notEqual(start, -1, name);
    const line = source.slice(start, source.indexOf('\n', start));
    vm.runInContext(line.endsWith(' }') ? line : source.slice(start, source.indexOf('\n}', start) + 2), ctx);
  }
  vm.runInContext(source.match(/^const E2E_DEVICE_KEY_TIMEOUT_MS\s*=.*$/m)[0], ctx);
  const b64 = ctx.bytesToBase64;
  const pepper = b64(bytes(32)), salt = b64(bytes(16)), raw = bytes(32);
  const previous = await ctx._e2eImportAesKey(raw);
  const kek = await ctx._e2eDeriveV2Kek(pass,salt,600000,pepper,user);
  const w = b64(await ctx._e2eGcmEnc(kek,raw,enc.encode('CryptIRC-E2E-KEYRING-v2\n'+user)));
  const c = b64(await ctx._e2eGcmEnc(previous,enc.encode('CryptIRC-E2E-KEYCHECK-v2'),enc.encode(user)));
  const kr = {blob:'e2k2.'+btoa(JSON.stringify({v:2,it:600000,s:salt,w,...(!cached && {c})})), migrated:true, has_identity:true};
  const local = {...state, seq:9, trust:{...state.trust, local:{fp:'local-fixture',ver:1,n:3}}};
  const stateBlob = async (s,k,v) => `e2e${v}.`+b64(await ctx._e2eGcmEnc(k,enc.encode(JSON.stringify(s)),ctx._e2eBlobAAD(ctx._e2eCtxSession('__state__'),v)));
  let serverBlob = await stateBlob(state,previous,2);
  const dev = cached ? {st:await stateBlob(local,previous,2),seq:9} : {st:'',seq:0};
  const rec = cached ? {v:1,k:previous} : undefined;
  const events = [], code = 'A'.repeat(43);
  let pin;
  Object.assign(ctx, {
    E2E:{_pepper:pepper}, _e2eReadKeyringPin:async()=>pin,
    _e2eIdbOp:async (mode,fn)=>{ assert.equal(mode,'readonly'); return fn({get:key=>{assert.equal(key,'m:'+user);return rec;}}); },
    _e2eBootStale:()=>false, _e2eDev:()=>dev, _e2eDevSave:()=>{}, _e2eDevKey:()=>user,
    _e2eLsGet:()=>({st:dev.st}), _e2eApplyMergedState:()=>{}, _e2eRequestSession:async()=>({blob:serverBlob}),
    _e2eReq:async()=>({...kr}), _e2eXLock:(_,fn)=>fn(),
    _e2eContinuityLock:message=>events.push(message), _e2eProveVault:()=>events.push('prove vault'),
    _e2eIdentityDialog:async()=>{events.push('confirm migration');return true;},
    _e2eSetupCode:async()=>{events.push('save recovery code');return code;},
    _e2ePrompt:async()=>{events.push('enter recovery code');return code;},
    _e2eStoreKeyring:async (blob,migrated,expect)=>{assert.equal(expect,kr.blob);assert.match(blob,/^e2k3\./);events.push('store wrapper');return {ok:true,migrated};},
    _e2eSaveKeyringPin:async (_,expected,next)=>{assert.equal(expected?.digest,pin?.digest);pin=next;return true;},
    _e2eLsDel:()=>{}, _e2eSetupPreference:()=>'', _e2eSys:()=>{}, _e2eToast:()=>{}, _e2eStatusTarget:()=>'',
  });
  return {ctx, kr, dev, events, raw, code, rec, stateBlob, setServer:blob=>{serverBlob=blob;}};
}

for (const cached of [false,true]) test(`explicit V2 recovery preserves settings (${cached?'old cache':'uncached'})`, async () => {
  const {ctx,kr,events} = await fixture(cached);
  assert.equal(await ctx._e2eOpenKeys(kr,user,0,null,false),null);
  assert.deepEqual(events,[],'passive discovery neither prompts nor migrates');
  assert.equal(await ctx._e2eOpenKeys(kr,user,0,null,true),null);
  assert.deepEqual(events.splice(0),['prove vault']);
  const opened = await ctx._e2eOpenKeys(kr,user,0,pass,true);
  assert.deepEqual(events,['confirm migration','save recovery code','store wrapper']);
  assert.equal(opened.next.previous,true);
  ctx.E2E.e2eEncKey = opened.keys.k;
  ctx.E2E._previousKey = opened.keys.previous;
  ctx.aesDecryptBlob = (blob,slot)=>ctx._e2eGcmDec(ctx.E2E._previousKey,ctx.base64ToBytes(blob.slice(5)),ctx._e2eBlobAAD(slot,2));
  assert.equal(await ctx._e2eLoadState(0,null,true),true);
  assert.equal(ctx.E2E.state.idfp,state.idfp);
  assert.equal(ctx.E2E.state.trust.peer.fp,state.trust.peer.fp);
  if (cached) {
    assert.equal(ctx.E2E.state.trust.local.fp,'local-fixture');
    assert.equal(ctx.E2E.state.trust.local.ver,1);
  }
});

test('a browser returning after finalization checkpoints its authenticated local settings', async () => {
  const {ctx,kr,dev,code,events,stateBlob,setServer} = await fixture(true);
  const master = bytes(32);
  const key = await ctx._e2eImportAesKey(master);
  kr.blob = await ctx._e2eWrapKeyring(master,null,code,user);
  setServer(await stateBlob(state,key,3));
  assert.equal(await ctx._e2eOpenKeys(kr,user,0,null,false),null);
  assert.deepEqual(events,[]);
  const opened = await ctx._e2eOpenKeys(kr,user,0,null,true);
  assert.deepEqual(events,['enter recovery code']);
  assert.equal(opened.next.legacy,true);
  ctx.E2E.e2eEncKey = opened.keys.k;
  ctx.aesDecryptBlob = (blob,slot)=>ctx._e2eGcmDec(opened.keys.k,ctx.base64ToBytes(blob.slice(5)),ctx._e2eBlobAAD(slot));
  for (let attempt = 0; attempt < 2; attempt++) {
    // A retry before the pin was saved can authenticate the now-current local copy.
    assert.equal(await ctx._e2eLoadState(0,null,true,opened.localPrevious,opened.bridgeLegacy),true);
    assert.match(dev.st,/^e2e3\./);
    const loaded = await ctx._e2eDecodeState(dev.st,key);
    assert.equal(loaded.seq,9);
    assert.equal(loaded.idfp,state.idfp);
    assert.equal(loaded.trust.peer.fp,state.trust.peer.fp);
    assert.equal(loaded.trust.local.fp,'local-fixture');
  }
});
