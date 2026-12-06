import assert from 'node:assert/strict';
import {webcrypto} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {test} from 'node:test';
import vm from 'node:vm';

const engine = readFileSync(new URL('../static/e2e.js', import.meta.url), 'utf8');
const mlkem = readFileSync(new URL('../static/pq-mlkem.js', import.meta.url), 'utf8');
const subtle = webcrypto.subtle;
const curve = (name, uses) => subtle.generateKey({name, namedCurve:'P-256'}, true, uses);
const exportKey = async key => Buffer.from(await subtle.exportKey('raw',key)).toString('base64');
const sign = async (key, bytes) =>
  Buffer.from(await subtle.sign({name:'ECDSA',hash:'SHA-256'},key,bytes)).toString('base64');

async function fixture(loadMlkem) {
  const context = vm.createContext({crypto:webcrypto, TextEncoder, TextDecoder, Uint8Array, atob, btoa, console});
  context.window = context;
  if (loadMlkem) vm.runInContext(mlkem,context);
  vm.runInContext(engine,context);
  context.E2E.identityKeys = {
    dhKeyPair: await curve('ECDH',['deriveBits']),
    signKeyPair: await curve('ECDSA',['sign','verify']),
  };
  const peerDh = await curve('ECDH',['deriveBits']);
  const peerSign = await curve('ECDSA',['sign','verify']);
  const prekey = await curve('ECDH',['deriveBits']);
  const prekeyBytes = await subtle.exportKey('raw',prekey.publicKey);
  const bundle = {
    identity_dh_key: await exportKey(peerDh.publicKey),
    identity_sign_key: await exportKey(peerSign.publicKey),
    signed_prekey: {
      key_id: 1,
      public_key: Buffer.from(prekeyBytes).toString('base64'),
      signature: await sign(peerSign.privateKey,prekeyBytes),
    },
  };
  const generation = vm.createContext({crypto:webcrypto, Uint8Array, TextEncoder, TextDecoder});
  vm.runInContext(mlkem,generation);
  const {publicKey,secretKey} = generation.CryptIRCMLKEM.keygen();
  secretKey.fill(0);
  const keyId = 2;
  bundle.pq_prekey = {
    key_id:keyId,
    public_key:Buffer.from(publicKey).toString('base64'),
    signature:await sign(peerSign.privateKey,context._e2ePqPrekeySigData(keyId,publicKey)),
  };
  return {context,bundle};
}

test('a signed PQ bundle requires the local ML-KEM asset', async () => {
  const {context,bundle} = await fixture(false);
  await assert.rejects(context.x3dhInitiate(bundle),/E2E_PQ_UNSUPPORTED.*reload CryptIRC/);
});

test('a signed PQ bundle with ML-KEM loaded initiates PQXDH', async () => {
  const {context,bundle} = await fixture(true);
  const result = await context.x3dhInitiate(bundle);
  assert.equal(result.pq.key_id,bundle.pq_prekey.key_id);
  assert.equal(Buffer.from(result.pq.ct,'base64').length,1088);
  assert.equal(result.sharedSecret.length,64);
});

test('a classic bundle initiates X3DH without the ML-KEM asset', async () => {
  const {context,bundle:{pq_prekey,...classic}} = await fixture(false);
  const result = await context.x3dhInitiate(classic);
  assert.equal(result.pq,null);
  assert.equal(result.sharedSecret.length,64);
});

test('an interrupted private prekey save is retried on the next keyring check', async () => {
  const {context} = await fixture(true);
  context.E2E.keyReady = true;
  vm.runInContext('_e2eIdentityRevisions.set(E2E.identityKeys, "fixture-revision")',context);
  context._e2eMakePqPrekey = async keyId => ({
    byId:'private fixture by id', current:'private fixture', prekey:{key_id:keyId},
  });
  const keyring = {has_identity:true};
  const writes = [];
  context._e2eWs = async message => { writes.push(message); return false; };
  await context._e2eEnsurePqPrekey(keyring,context.E2E._lockGen);
  assert.deepEqual(writes.map(m => m.type),['e2e_store_session']);

  writes.length = 0;
  context._e2eWs = async message => { writes.push(message); return true; };
  await Promise.all([
    context._e2eEnsurePqPrekey(keyring,context.E2E._lockGen),
    context._e2eEnsurePqPrekey(keyring,context.E2E._lockGen),
  ]);
  assert.deepEqual(writes.map(m => m.type),['e2e_store_session','e2e_store_session','e2e_publish_pq_prekey']);
  const publication = writes[2];
  assert.equal(publication.id_hash,'fixture-revision');
  assert.equal(writes[0].partner,'__pqspk__' + publication.prekey.key_id);
  assert.equal(writes[1].partner,'__pqspk__');

  await context._e2eEnsurePqPrekey({has_identity:true, pq_prekey:true},context.E2E._lockGen);
  assert.equal(writes.length,3);
});

test('state merge retains a PQ observation for the same pinned identity', async () => {
  const {context} = await fixture(false);
  const plain = {fp:'peer pin', ver:1, n:4};
  const observed = {fp:'peer pin', ver:0, n:3, pq:1};
  for (const [local, remote] of [[plain, observed], [observed, plain], [plain, {...observed,n:4}]]) {
    const state = {trust:{bob:local}};
    context._e2eMergeStateInto(state,{trust:{bob:remote}});
    assert.equal(state.trust.bob.pq,1);
    assert.equal(state.trust.bob.n,4);
    assert.equal(state.trust.bob.ver,1);
  }
  const state = {trust:{bob:observed}};
  context._e2eMergeStateInto(state,{trust:{bob:{...plain,fp:'replacement pin'}}});
  assert.equal(state.trust.bob.fp,'replacement pin');
  assert.equal(state.trust.bob.pq,undefined);
});
