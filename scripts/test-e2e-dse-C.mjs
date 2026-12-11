// DSE group C (first contact, post-quantum downgrade, unanswered key requests, one-time keys):
// the owner's decision is "make it visible, no new prompts". These tests load the real
// static/e2e.js into a vm (Node's WebCrypto, synthetic keys, no network) and check what the
// user is shown. Usage: node scripts/test-e2e-dse-C.mjs [path/to/e2e.js]
import assert from 'node:assert/strict';
import {webcrypto} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {test} from 'node:test';
import vm from 'node:vm';

const engine = readFileSync(process.argv[2] || new URL('../static/e2e.js', import.meta.url), 'utf8');
const app = readFileSync(new URL('../static/app.js', import.meta.url), 'utf8');
const mlkem = readFileSync(new URL('../static/pq-mlkem.js', import.meta.url), 'utf8');
const subtle = webcrypto.subtle;
const NET = '0f7e3c1a-1111-4222-8333-944455556666';
const key = nick => `@${NET}:${nick}`;
const curve = (name, uses) => subtle.generateKey({name, namedCurve:'P-256'}, true, uses);
const raw = async k => Buffer.from(await subtle.exportKey('raw', k)).toString('base64');

async function identity() {
  const dhKeyPair = await curve('ECDH', ['deriveBits']);
  const signKeyPair = await curve('ECDSA', ['sign', 'verify']);
  return {keys:{dhKeyPair, signKeyPair}, pub:[await raw(dhKeyPair.publicKey), await raw(signKeyPair.publicKey)]};
}

function fixture({withMlkem = false} = {}) {
  const notices = [];
  const store = new Map();
  const context = vm.createContext({
    crypto:webcrypto, TextEncoder, TextDecoder, Uint8Array, atob, btoa, console,
    localStorage:{getItem:k => store.has(k) ? store.get(k) : null, setItem:(k, v) => store.set(k, String(v)), removeItem:k => store.delete(k)},
    currentUser:'alice', setTimeout:() => 0, clearTimeout:() => {},
    _dmTarget:nick => nick, getNick:() => 'alice', wsend:() => true,
    networks:[{config:{id:NET}, connected:true}],
    sysMsg:(cid, target, text) => notices.push({cid, target, text}),
  });
  context.window = context;
  if (withMlkem) vm.runInContext(mlkem, context);
  vm.runInContext(engine, context);
  // Chat policy and /ignore are not what these tests are about.
  context._e2eDmGated = () => false;
  context._e2eSenderIgnored = () => false;
  return {context, notices, run:code => vm.runInContext(code, context)};
}

// DSE-1-2 + DSE-5-4 + DSE-8-2
test('first contact shows the same safety phrase on both sides, with the command to verify it', async () => {
  const alice = await identity(), bob = await identity();
  const seen = [];
  for (const [me, peer, peerNick] of [[alice, bob, 'bob'], [bob, alice, 'alice']]) {
    const f = fixture();
    f.context.E2E.identityKeys = me.keys;
    const fp = await f.context.computeIdentityFingerprint(...peer.pub);
    const trust = await f.context.e2eCheckTrust(peerNick, fp, {connId:NET, peerKey:key(peerNick), keys:peer.pub});
    assert.equal(trust.status, 'tofu', 'trust on first use stays automatic (no question)');
    const line = f.notices.find(n => n.text.includes('now end-to-end encrypted'));
    assert.ok(line, 'the "now encrypted" line is shown');
    assert.equal(line.cid, NET);
    // FBL-1-1: the phrase is 26 words now, one half of 13 from each identity (the 12-word
    // phrase was one joint hash, which a man in the middle could match with about 2^48 tries).
    const phrase = /Safety phrase: ((?:\S+ ){25}\S+) —/.exec(line.text)?.[1];
    assert.ok(phrase, `the line carries the 26-word safety phrase: ${line.text}`);
    assert.ok(line.text.includes(`/encrypt verify ${peerNick}`), 'and the command to verify it');
    assert.equal(phrase, await f.context.safetyPhraseV3(...me.pub, ...peer.pub));
    seen.push(phrase);
  }
  assert.equal(seen[0], seen[1], 'both people see the same words, so comparing them detects a man in the middle');
});

test('first contact without the own identity at hand still shows the fingerprint', async () => {
  const bob = await identity();
  const f = fixture();
  const fp = await f.context.computeIdentityFingerprint(...bob.pub);
  await f.context.e2eCheckTrust('bob', fp, {connId:NET, peerKey:key('bob'), keys:bob.pub});
  const line = f.notices.find(n => n.text.includes('now end-to-end encrypted'));
  assert.ok(line.text.includes(`Their fingerprint: ${fp}`) && line.text.includes('/encrypt verify bob'), line.text);
});

// DSE-1-1 + DSE-5-2 + DSE-8-3, changed by FBL-1-3: the notice used to show only on the very
// first pin (or for a contact already marked pq:1) and stayed quiet on every later classic
// setup, which is the silent downgrade the Fable audit found. It now shows for EVERY
// session set up without post-quantum protection, and a contact known to support it is not
// set up classic without the user's choice (scripts/test-e2e-fbl-C.mjs has those flows).
test('every session set up without post-quantum protection says so', () => {
  const f = fixture({withMlkem:true});
  f.context.E2E.state = {trust:{[key('bob')]:{fp:'pin', ver:false, n:1}}, dm:{}, ch:{}};
  f.context._e2eWarnPqDowngrade(key('bob'), 'pin', 'bob', NET, 'peer');
  assert.equal(f.notices.length, 1);
  assert.match(f.notices[0].text, /session with bob was set up without post-quantum protection/);
  assert.match(f.notices[0].text, /\/encrypt restart bob/);
  f.notices.length = 0;
  f.context._e2eWarnPqDowngrade(key('bob'), 'pin', 'bob', NET, 'peer');
  assert.equal(f.notices.length, 1, 'a later classic session is told again (it used to stay quiet)');
  f.notices.length = 0;
  f.context._e2eWarnPqDowngrade(key('bob'), 'pin', 'bob', NET, 'chosen');
  assert.match(f.notices[0]?.text || '', /as you chose/, 'a setup the user accepted without it is still marked');
});

test('a page that cannot do post-quantum itself says that, and does not blame the contact', () => {
  const f = fixture({withMlkem:false});
  f.context.E2E.state = {trust:{[key('bob')]:{fp:'pin', ver:false, n:1}}, dm:{}, ch:{}};
  f.context._e2eWarnPqDowngrade(key('bob'), 'pin', 'bob', NET, 'local');
  assert.equal(f.notices.length, 1);
  assert.match(f.notices[0].text, /this device could not load it/);
  assert.ok(!/bob's keys came without it/.test(f.notices[0].text));
});

test('both the initiator and the responder report every classic setup', () => {
  assert.ok(engine.includes("else _e2eWarnPqDowngrade(nk, trust.pin, _e2eDmNick(nk), opts.connId, classicWhy);"), 'responder');
  assert.ok(engine.includes("else { _e2eWarnPqDowngrade(k, trust.pin, nick, pend.cid, classicWhy); E2E._classicOk.delete(k); }"), 'initiator');
});

// DSE-5-1
test('a first message sent in clear after the key request went unanswered is shown as unencrypted', () => {
  const f = fixture();
  const probeKey = `${NET}\n${key('bob')}`;
  f.context.e2eTellTimeoutPlain(probeKey);
  assert.equal(f.notices.length, 1);
  const n = f.notices[0];
  assert.equal(n.cid, NET);
  assert.equal(n.target, 'bob');
  assert.match(n.text, /^🔓 Sent without encryption: no encryption keys arrived from bob/);
  assert.match(n.text, /\/encrypt on bob/);
  assert.ok(!n.text.includes('went unencrypted'), 'distinct from the late-reply warning');
  f.context.e2eTellTimeoutPlain(probeKey);
  assert.equal(f.notices.length, 1, 'once per contact, not on every message to an ordinary IRC user');
  f.context.e2eTellTimeoutPlain(`${NET}\n${key('carol')}`);
  assert.equal(f.notices.length, 2, 'another contact is told separately');
  // The plaintext hand-off that follows an unanswered lookup is what reports it.
  assert.ok(/const sent=wsend\(msg\);\s*if\(sent && timeoutProbe\)\{\s*_e2eNoteUnansweredPlain\(timeoutProbe.key,timeoutProbe.req\);[^}]*e2eTellTimeoutPlain\(timeoutProbe.key\);\s*\}/.test(app),
    'the send queue reports it right after handing the message over');
  // The late-reply bookkeeping is unchanged and shows nothing by itself.
  f.notices.length = 0;
  f.context._e2eNoteUnansweredPlain(`${NET}\n${key('dave')}`, 'd'.repeat(32));
  assert.equal(f.notices.length, 0);
});

// DSE-1-4 + DSE-7-5
test('a session set up without a one-time prekey says so', async () => {
  const f = fixture();
  f.context.E2E.identityKeys = (await identity()).keys;
  const peer = await identity();
  const spk = await curve('ECDH', ['deriveBits']);
  const spkBytes = await subtle.exportKey('raw', spk.publicKey);
  const bundle = {identity_dh_key:peer.pub[0], identity_sign_key:peer.pub[1], signed_prekey:{key_id:1,
    public_key:Buffer.from(spkBytes).toString('base64'),
    signature:Buffer.from(await subtle.sign({name:'ECDSA', hash:'SHA-256'}, peer.keys.signKeyPair.privateKey, spkBytes)).toString('base64')}};
  const result = await f.context.x3dhInitiate(bundle);
  assert.equal(result.usedOTPKId, null, 'the drained (or rate-limited) bundle gives a 3-DH session');
  assert.ok(engine.includes('if (usedOTPKId == null) _e2eNoteNoOneTimeKey(nick, pend.cid);'), 'the initiator reports it');
  f.context._e2eNoteNoOneTimeKey('bob', NET);
  assert.match(f.notices[0].text, /without a one-time key/);
  assert.match(f.notices[0].text, /\/encrypt restart bob/);
});
