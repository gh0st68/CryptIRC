// Round 2, fixer I: Signal DM residuals. Offline: the shipped static/e2e.js runs in node vm
// contexts with disposable WebCrypto keys and stubs for the page (no server, browser, network
// or user data).
//  1. DSE-2-1 residual: dated key exchanges (an offer that never set up a session here can't
//     be replayed after 30 days; an identity that dates its offers can't be fed undated ones).
//  2. Legacy nick-only keys: the server's session list can't choose between a nick-only key
//     and a network-scoped one.
//  3. "keeps encryption off" marks: the browser marks the ones the user confirmed.
//  4. Locked device: a stale "off" record is dropped when the server shows encryption on.
// Usage: node scripts/test-e2e-r2-I.mjs [path/to/e2e.js]
// (run against the base tree's e2e.js to see which checks fail there.)
import assert from 'node:assert/strict';
import { webcrypto } from 'node:crypto';
import { execFileSync } from 'node:child_process';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import vm from 'node:vm';

const ENGINE_URL = process.argv[2] || new URL('../static/e2e.js', import.meta.url);
const ENGINE = readFileSync(ENGINE_URL, 'utf8');
const NET = '0f7e3c1a-1111-4222-8333-944455556666';
const key = nick => `@${NET}:${nick}`;
const b64 = bytes => Buffer.from(bytes).toString('base64');
const rand = n => webcrypto.getRandomValues(new Uint8Array(n));
const DAY = 86400;

function engine(source = ENGINE, { keyReady = true, state = undefined } = {}) {
  const store = new Map();
  const notices = [];
  const sends = [];
  const localStorage = {
    getItem: k => store.has(k) ? store.get(k) : null,
    setItem: (k, v) => store.set(k, String(v)),
    removeItem: k => store.delete(k),
  };
  const context = vm.createContext({
    crypto: webcrypto, TextEncoder, TextDecoder, atob, btoa, localStorage, console, currentUser: 'alice', structuredClone,
    setTimeout: () => 0, clearTimeout: () => {}, getNick: () => 'alice', wsend: f => { sends.push(f); return true; },
    sysMsg: (...args) => notices.push(args), _isServiceNick: () => false, _dmTarget: n => n,
    updateE2EIndicator: () => {}, showToast: () => {},
  });
  context.window = context;
  const run = code => vm.runInContext(code, context);
  run(source);
  context.__state = state === undefined ? { v: 1, seq: 1, idfp: 'own', trust: {}, ch: {}, dm: {} } : state;
  run(`E2E.keyReady = ${keyReady}; E2E.identityReady = ${keyReady}; E2E.state = __state; E2E._dmPolicyPending = null;`);
  context.saveSession = async (nick, session) => { context.E2E.dmSessions[nick] = session; };
  context._e2eWriteDeviceSession = async () => {};
  return { run, context, notices, sends, localStorage };
}

// ─── 1. DSE-2-1 residual: dated offers ───────────────────────────────────────────────
// A contact identity with a real ECDSA key, and offers signed exactly like x3dhInitiate does.
async function contact() {
  const sign = await webcrypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign', 'verify']);
  const dh = await webcrypto.subtle.generateKey({ name: 'ECDH', namedCurve: 'P-256' }, true, ['deriveBits']);
  const signPub = b64(new Uint8Array(await webcrypto.subtle.exportKey('raw', sign.publicKey)));
  const dhPub = b64(new Uint8Array(await webcrypto.subtle.exportKey('raw', dh.publicKey)));
  return { sign, signPub, dhPub };
}
const sig = async (who, data) => b64(new Uint8Array(await webcrypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, who.sign.privateKey, data)));
// The time signature is built here from the documented format (not with the engine's own
// helper), so the same checks also run against an engine that does not know about it.
async function offer(e, who, { ts = null, tamper = null } = {}) {
  const h = { sender_ik: who.dhPub, sender_sign_ik: who.signPub, ephemeral_pub: b64(rand(65)), used_otpk_id: null, spk_id: 1 };
  e.context.__h = h;
  h.sender_sign_sig = await sig(who, await e.run('_x3dhHeaderSigData(__h)'));
  if (ts !== null) {
    h.ts = ts;
    const base = await e.run('_x3dhHeaderSigData(__h)');
    const head = new TextEncoder().encode(`CryptIRC-OFFER-TIME-v1\n${ts}\n`);
    const data = new Uint8Array(head.length + base.length); data.set(head); data.set(base, head.length);
    h.ts_sig = await sig(who, data);
  }
  if (tamper) tamper(h);
  return h;
}
function receiver(source = ENGINE) {
  const e = engine(source);
  const nk = key('bob');
  e.run(`E2E.trustStore[${JSON.stringify(nk)}] = { fingerprint: 'fp-bob' };
    E2E.state.trust[${JSON.stringify(nk)}] = { fp: 'fp-bob', ver: false, t: 1, n: 1 }; E2E.state.dm[${JSON.stringify(nk)}] = { on: 1, n: 1 };`);
  const calls = [];
  e.context.computeIdentityFingerprint = async () => 'fp-bob';
  e.context.e2ePinMatchesIdentity = async pin => pin === 'fp-bob';
  e.context.e2eCheckTrust = async () => ({ status: 'ok', pin: 'fp-bob' });
  e.context.x3dhRespond = async header => { calls.push(header.ephemeral_pub); throw new Error('REACHED x3dhRespond'); };
  const establish = header => { e.context.__h = header;
    return e.run(`_e2eEstablishInner('bob', __h, { connId: ${JSON.stringify(NET)}, peerKey: ${JSON.stringify(nk)}, envelope: { h: {}, c: '' } })`); };
  return { e, nk, calls, establish };
}
const now = () => Math.floor(Date.now() / 1000);

test('a dated offer older than 30 days, or dated ahead, is refused before any key agreement', async () => {
  const { e, calls, establish } = receiver();
  const bob = await contact();
  const old = await offer(e, bob, { ts: now() - 31 * DAY });
  assert.equal((await establish(old)).why, 'stale', 'a 31-day-old recording is refused');
  const ahead = await offer(e, bob, { ts: now() + 2 * DAY });
  assert.equal((await establish(ahead)).why, 'future');
  assert.deepEqual(calls, [], 'neither reached the key agreement');
  // Within the window (the receiver was away for weeks): still accepted.
  await assert.rejects(establish(await offer(e, bob, { ts: now() - 29 * DAY })), /REACHED/);
  await assert.rejects(establish(await offer(e, bob, { ts: now() + 600 })), /REACHED/, 'a few minutes of clock skew is fine');
});

test('the date is covered by the identity signature: changing or stripping half of it is refused', async () => {
  const { e, calls, establish } = receiver();
  const bob = await contact();
  const moved = await offer(e, bob, { ts: now() - 40 * DAY, tamper: h => { h.ts = now(); } });
  assert.equal((await establish(moved)).why, 'invalid', 'a re-dated recording fails the signature');
  const sigOnly = await offer(e, bob, { ts: now(), tamper: h => { delete h.ts; } });
  assert.equal((await establish(sigOnly)).why, 'invalid');
  const other = await contact();
  const foreign = await offer(e, bob, { ts: now() });
  foreign.ts_sig = (await offer(e, other, { ts: foreign.ts })).ts_sig;
  assert.equal((await establish(foreign)).why, 'invalid', 'a time signature by another key');
  assert.deepEqual(calls, []);
});

test('an identity that sent a dated offer is pinned as dating them; its undated offers are refused', async () => {
  const { e, nk, calls, establish } = receiver();
  const bob = await contact();
  // FBL-1-2: an undated offer is refused from anyone, also a contact never seen dating its
  // offers (the date could simply be removed from a recording).
  assert.equal((await establish(await offer(e, bob))).why, 'untimed');
  await assert.rejects(establish(await offer(e, bob, { ts: now() })), /REACHED/);
  // A dated offer that sets up a session marks the pin (like pq:1).
  e.context.x3dhRespond = async () => ({ sharedSecret: new Uint8Array(64), identityAD: b64(rand(64)), consumedOtpkId: null,
    selectedSpk: { pub: 'SPK', priv: {} } });
  e.context.__h = await offer(e, bob, { ts: now() });
  const r = await e.run(`_e2eEstablishInner('bob', __h, { connId: ${JSON.stringify(NET)}, peerKey: ${JSON.stringify(nk)} })`);
  assert.equal(r.ok, true, JSON.stringify(r));
  assert.equal(e.run(`E2E.state.trust[${JSON.stringify(nk)}].to`), 1);
  // A recording of bob's old undated offer is now refused (even with no session).
  e.run(`delete E2E.dmSessions[${JSON.stringify(nk)}]`);
  e.context.x3dhRespond = async header => { calls.push(header.ephemeral_pub); throw new Error('REACHED x3dhRespond'); };
  const before = calls.length;
  assert.equal((await establish(await offer(e, bob))).why, 'untimed');
  assert.equal(calls.length, before);
  // Shown in the usual "old key exchange … ignored" style.
  e.context.__r = { why: 'untimed' };
  assert.match(e.run(`_e2eRefusedResult(${JSON.stringify(nk)}, __r, {}, {}, 'bob', {})`).plaintext,
    /^🔐 \[ignored: an old Signal key exchange from bob .*Your encrypted chat is unchanged\]$/);
  e.context.__r = { why: 'stale' };
  assert.match(e.run(`_e2eRefusedResult(${JSON.stringify(nk)}, __r, {}, {}, 'bob', {})`).plaintext, /more than 30 days old/);
  // A different (changed, accepted) identity: its dated offers work, its undated ones do not.
  e.run(`E2E.state.trust[${JSON.stringify(nk)}] = { fp: 'fp-new', to: 1, n: 5 }`);
  const other = await contact();
  assert.equal((await establish(await offer(e, other))).why, 'untimed');
  await assert.rejects(establish(await offer(e, other, { ts: now() })), /REACHED/);
});

test('the "dates its offers" flag survives settings merges and trust rewrites for the same identity', () => {
  const e = engine();
  const nk = key('bob');
  e.run(`E2E.state.trust[${JSON.stringify(nk)}] = { fp: 'fp-bob', ver: false, t: 1, n: 2 };`);
  e.run(`_e2eStateMarkTimed(${JSON.stringify(nk)}, 'fp-bob')`);
  assert.equal(e.run(`E2E.state.trust[${JSON.stringify(nk)}].to`), 1);
  // Another device's newer copy (from a release that does not know the flag) merges in.
  e.context.__o = { v: 1, seq: 9, trust: { [nk]: { fp: 'fp-bob', ver: true, t: 1, n: 7 } }, ch: {}, dm: {} };
  e.run('_e2eMergeStateInto(E2E.state, __o)');
  assert.equal(e.run(`E2E.state.trust[${JSON.stringify(nk)}].to`), 1);
  // Verifying the contact rewrites the pin: the flag stays.
  e.run(`E2E.trustStore[${JSON.stringify(nk)}] = { fingerprint: 'fp-bob', verified: false }; _e2eStateSetTrust(${JSON.stringify(nk)})`);
  assert.equal(e.run(`E2E.state.trust[${JSON.stringify(nk)}].to`), 1);
  // A new identity does not inherit it.
  e.run(`E2E.trustStore[${JSON.stringify(nk)}] = { fingerprint: 'fp-other' }; _e2eStateSetTrust(${JSON.stringify(nk)})`);
  assert.equal(e.run(`E2E.state.trust[${JSON.stringify(nk)}].to`), undefined);
});

test('our own offers are dated, re-dated while still pending, and fit the IRC fragment limit', async () => {
  const e = engine();
  const me = await contact();
  e.context.__sk = me.sign;
  e.run(`E2E.identityKeys = { signKeyPair: __sk, dhKeyPair: { publicKey: null } }`);
  e.context._e2ePublicIdentity = async () => [me.dhPub, me.signPub];
  const h = await offer(e, me);
  e.context.__h = h;
  await e.run('_e2eStampOffer(__h)');
  assert.ok(Math.abs(h.ts - now()) < 5 && h.ts_sig.length === 88);
  // The receiver's check accepts it.
  assert.equal(await e.run('_e2eOfferTimeCheck(__h, null)'), '');
  // Still pending two days later (the contact is away): re-dated before it goes out again.
  const session = { x3dhPending: h };
  e.context.__s = session;
  h.ts = now() - 2 * DAY;
  await e.run('_e2eRefreshOfferTime(__s)');
  assert.ok(Math.abs(h.ts - now()) < 5, 're-dated');
  assert.equal(await e.run('_e2eOfferTimeCheck(__h, null)'), '');
  // Fresh: left alone. An offer of another identity (identity replaced since): never re-signed.
  const stamp = h.ts_sig;
  await e.run('_e2eRefreshOfferTime(__s)');
  assert.equal(h.ts_sig, stamp);
  const foreign = await offer(e, await contact(), { ts: now() - 2 * DAY });
  e.context.__s = { x3dhPending: foreign };
  await e.run('_e2eRefreshOfferTime(__s)');
  assert.equal(foreign.ts, now() - 2 * DAY);
  // A post-quantum offer with the date still fits 32 fragments at the smallest line budget.
  const pq = { ...h, pq_key_id: 1234567, pq_ct: b64(rand(1088)), used_otpk_id: 1234567, spk_id: 1234567, restart_sig: b64(rand(64)) };
  e.context.__pq = pq;
  const lines = e.run(`_e2eHeaderLines(__pq, ${JSON.stringify('n'.repeat(400))}, ${JSON.stringify(NET)})`);
  assert.ok(lines.length <= 32, `${lines.length} fragments`);
});

// Older CryptIRC (the base of this round) ignores the two new fields.
test('an older CryptIRC still accepts a dated offer (unknown header fields are ignored)', async t => {
  let base;
  try { base = execFileSync('git', ['show', '514bd09:static/e2e.js'], { cwd: new URL('..', import.meta.url), encoding: 'utf8', maxBuffer: 64 << 20 }); }
  catch (_) { t.skip('base revision 514bd09 not available'); return; }
  const { e, establish } = receiver(base);
  const bob = await contact();
  const dated = await offer(e, bob, { ts: now() });
  e.context.__h = dated;
  assert.equal(await e.run('_e2eVerifyOffer(__h)'), true);
  await assert.rejects(establish(dated), /REACHED/);
});

// ─── 2. Legacy nick-only keys: the server's list can't steer the key lookup ──────────
test('the server\'s session list cannot choose between a nick-only key and a scoped one', () => {
  const lists = [[], ['bob'], [key('bob')], ['bob', key('bob')]];
  // A chat that has a legacy nick-only session (or setting) on this account keeps it.
  for (const evidence of ['E2E.dmSessions.bob = { RK: "rk" }', 'E2E.state.dm.bob = { on: 1, n: 1 }']) {
    for (const peers of lists) {
      const e = engine();
      e.run(evidence);
      e.context.__p = peers;
      e.run('E2E._serverHints = { peers: __p, channels: [] }');
      assert.equal(e.run(`_e2eDmKey('bob', ${JSON.stringify(NET)})`), 'bob', `${evidence} / server lists ${peers}`);
    }
  }
  // A nick this account knows nothing about is scoped, whatever the server lists.
  for (const peers of lists) {
    const e = engine();
    e.context.__p = peers;
    e.run('E2E._serverHints = { peers: __p, channels: [] }');
    assert.equal(e.run(`_e2eDmKey('bob', ${JSON.stringify(NET)})`), key('bob'), `server lists ${peers}`);
  }
  // This device's own record of a scoped chat wins, whatever the server lists.
  for (const peers of lists) {
    const e = engine();
    e.run(`E2E.state.dm[${JSON.stringify(key('bob'))}] = { on: 1, n: 1 }; E2E.dmSessions.bob = { RK: 'rk' }`);
    e.context.__p = peers;
    e.run('E2E._serverHints = { peers: __p, channels: [] }');
    assert.equal(e.run(`_e2eDmKey('bob', ${JSON.stringify(NET)})`), key('bob'));
  }
});

test('a nick-only session the server lists still holds messages until this account can read its own', async () => {
  // Locked, fresh browser (no hints): only the server's list.
  const locked = engine(ENGINE, { keyReady: false, state: null });
  locked.run(`E2E._serverHints = { peers: ['dave'], channels: [] }; E2E._krReceived = true;`);
  assert.equal(locked.run(`_e2eDmKey('dave', ${JSON.stringify(NET)})`), key('dave'));
  assert.equal(locked.run(`e2eTargetState('dave', { conn_id: ${JSON.stringify(NET)} }).mode`), 'blocked');
  assert.equal(locked.run(`e2eTargetState('erin', { conn_id: ${JSON.stringify(NET)} }).mode`), 'none');
  // Unlocked, the listed nick-only session not restored (missing or still loading): held too.
  const open = engine();
  open.run(`E2E._serverHints = { peers: ['dave'], channels: [] }; E2E._krReceived = true;`);
  assert.equal(open.run(`e2eTargetState('dave', { conn_id: ${JSON.stringify(NET)} }).mode`), 'blocked');
  // Sending restores the listed nick-only session (it opens only if it is this account's own).
  const restored = [];
  open.context._e2eLazyRestore = async k => { restored.push(k); };
  await open.run(`e2eEncryptOutgoing('dave', 'hi', ${JSON.stringify(NET)})`);
  assert.ok(restored.includes('dave'), String(restored));
  // Once the user turns that chat off, it is ordinary IRC.
  open.run(`E2E.state.dm[${JSON.stringify(key('dave'))}] = { on: 0, n: 2 }`);
  assert.equal(open.run(`e2eTargetState('dave', { conn_id: ${JSON.stringify(NET)} }).mode`), 'none');
});

// ─── 3. "keeps encryption off" marks the user confirmed are marked as such ─────────────
test('/encrypt peer-off (the pop-up\'s confirmed action) sends the user-confirmed mark', async () => {
  const e = engine();
  e.context.e2eSysMsg = () => {};
  // (The sealed choice is saved first: the server is told only after a confirmed save.)
  e.run(`e2eSaveState = () => (E2E._stateSaving = Promise.resolve(true))`);
  e.run(`E2E.dmPolicy = { user: 'alice', enabled: true, asked: true, explicit: [], plain: [], plainExpires: {}, skew: 0 }`);
  await e.run(`_e2eRunEncryptCommand(['peer-off', 'bob'], ${JSON.stringify(NET)}, 'bob', 'bob')`);
  const frame = e.sends.find(f => f.type === 'e2e_set_dm_policy');
  assert.ok(frame, 'policy change sent');
  assert.deepEqual([...frame.plain_add], [key('bob')]);
  assert.equal(frame.plain_confirmed, true);
});

test('/encrypt peer-off tells the server nothing when its sealed choice could not be saved', async () => {
  const e = engine();
  const said = [];
  e.context.e2eSysMsg = (t, text) => said.push(text);
  e.run(`e2eSaveState = () => (E2E._stateSaving = Promise.resolve(false))`);
  e.run(`E2E.dmPolicy = { user: 'alice', enabled: true, asked: true, explicit: [], plain: [], plainExpires: {}, skew: 0 }`);
  await e.run(`_e2eRunEncryptCommand(['peer-off', 'bob'], ${JSON.stringify(NET)}, 'bob', 'bob')`);
  assert.equal(e.sends.filter(f => f.type === 'e2e_set_dm_policy').length, 0);
  assert.ok(said.some(t => /Could not save "send normally"/.test(t)), said.join('\n'));
});

test('every plain_add the browser sends is a user confirmation', () => {
  // Static check over the shipped sources: no other call site adds the mark.
  for (const file of ['../static/e2e.js', '../static/app.js']) {
    const src = readFileSync(new URL(file, import.meta.url), 'utf8');
    for (const m of src.matchAll(/e2eSetDmPolicy\(\{[^}]*plain_add[^}]*\}\)/g)) {
      assert.match(m[0], /plain_confirmed:\s*true/, `${file}: ${m[0]}`);
    }
  }
});

// ─── 4. Locked device: stale "off" records ─────────────────────────────────────────────
function lockedPage(hints) {
  const e = engine(ENGINE, { keyReady: false, state: null });
  e.localStorage.setItem('cryptirc_e2e_hint_alice', JSON.stringify(hints));
  const policy = ev => { e.context.__ev = { asked: true, explicit: [], plain: [], ...ev }; e.run('e2eOnDmPolicy(__ev)'); };
  const gated = nick => e.run(`_e2eDmGated(${JSON.stringify(key(nick))})`);
  return { e, policy, gated };
}

// (Auto-encrypt: the owner's "off" no longer releases encrypted chats at all; the stale record
// is still dropped. scripts/test-e2e-auto-encrypt.mjs.)
test('locked: the owner\'s "off" keeps encrypted chats encrypted; a stale "off" record is dropped after the server showed "on" again', () => {
  const { e, policy, gated } = lockedPage({ dm: [key('bob')], ch: [], pd: [key('bob')], px: [], ao: true });
  policy({ enabled: false });
  assert.equal(gated('bob'), false, 'the owner turned auto-encrypt off: an encrypted chat stays encrypted (held until unlock)');
  assert.equal(gated('newbie'), true, 'a new chat goes out normally');
  // The owner turned it back on elsewhere; this device is still locked and sees it.
  policy({ enabled: true });
  assert.equal(JSON.parse(e.localStorage.getItem('cryptirc_e2e_hint_alice')).ao, false);
  // A forged "off" now holds the chat (until unlock) instead of sending in clear.
  policy({ enabled: false });
  assert.equal(gated('bob'), false);
  assert.equal(e.run(`e2eTargetState('bob', { conn_id: ${JSON.stringify(NET)} }).mode`), 'blocked');
});

test('locked: a locked-time "off" is dropped the same way; this page\'s own unsaved "off" is kept', () => {
  const { e, policy, gated } = lockedPage({ dm: [key('bob')], ch: [], pd: [key('bob')], px: [], ao: false });
  e.localStorage.setItem('cryptirc_e2e_acct_off_alice', JSON.stringify({ off: 1, t: 1000 }));
  policy({ enabled: true });
  assert.equal(e.localStorage.getItem('cryptirc_e2e_acct_off_alice'), null);
  policy({ enabled: false });
  assert.equal(gated('bob'), false);
  // The owner turns it off on this locked page; a stale "on" arriving before the server saved
  // it does not undo the choice.
  e.run('e2eSetDmEncryption(false)');
  policy({ enabled: true });
  assert.equal(JSON.parse(e.localStorage.getItem('cryptirc_e2e_acct_off_alice')).off, 1);
  assert.equal(gated('bob'), false, 'bob stays encrypted (auto-encrypt off changes only how chats start)');
  assert.equal(gated('newbie'), true, 'this page\'s own "off" applies to new chats');
});
