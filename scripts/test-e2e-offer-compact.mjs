// 0.5.49: the compact f1 offer (binary version 2) and its capability signal.
// Offline: the shipped static/e2e.js (and pq-mlkem.js) in node vm contexts with disposable
// WebCrypto keys (no server, browser, network or user data). A real PQXDH offer is built,
// signed and dated like x3dhInitiate + _e2eStampOffer do; it must decode to exactly the same
// object (same keys, order and values), verify with the same signatures, and take fewer
// lines and bytes than the legacy fragments. Prints the sizes (lines, bytes) it measured.
// Usage: node scripts/test-e2e-offer-compact.mjs [path/to/e2e.js]
import assert from 'node:assert/strict';
import { webcrypto } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import vm from 'node:vm';

const ENGINE = readFileSync(process.argv[2] || new URL('../static/e2e.js', import.meta.url), 'utf8');
const MLKEM = readFileSync(new URL('../static/pq-mlkem.js', import.meta.url), 'utf8');
const NET = '0f7e3c1a-1111-4222-8333-944455556666';
const b64 = bytes => Buffer.from(bytes).toString('base64');
const rand = n => webcrypto.getRandomValues(new Uint8Array(n));

function engine(nick = 'alice') {
  const context = vm.createContext({
    crypto: webcrypto, TextEncoder, TextDecoder, atob, btoa, console, structuredClone, currentUser: 'alice',
    localStorage: { getItem: () => null, setItem: () => {}, removeItem: () => {} },
    setTimeout: () => 0, clearTimeout: () => {}, getNick: () => nick, wsend: () => true,
    sysMsg: () => {}, _isServiceNick: () => false, _dmTarget: n => n, updateE2EIndicator: () => {},
  });
  context.window = context;
  const run = code => vm.runInContext(code, context);
  run(MLKEM);
  run(ENGINE);
  run(`E2E.keyReady = true; E2E.identityReady = true; E2E.state = { v: 1, seq: 1, idfp: 'own', trust: {}, ch: {}, dm: {} };`);
  return { run, context };
}
const rawPub = async key => b64(new Uint8Array(await webcrypto.subtle.exportKey('raw', key)));

// An offer as x3dhInitiate builds it: real P-256 keys, a real ML-KEM-768 ciphertext, signed
// with the identity signing key, then dated (_e2eStampOffer). `opts`: otpk (id or null),
// pq (bool), restart (bool).
async function offer(e, { otpk = 7, pq = true, restart = false } = {}) {
  const dh = await webcrypto.subtle.generateKey({ name: 'ECDH', namedCurve: 'P-256' }, true, ['deriveBits']);
  const sign = await webcrypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign', 'verify']);
  const eph = await webcrypto.subtle.generateKey({ name: 'ECDH', namedCurve: 'P-256' }, true, ['deriveBits']);
  e.context.E2E.identityKeys = { dhKeyPair: dh, signKeyPair: sign };
  let ct = null;
  if (pq) { const kem = e.context.CryptIRCMLKEM; const { publicKey } = kem.keygen(); ct = b64(kem.encapsulate(publicKey).cipherText); }
  const h = { sender_ik: await rawPub(dh.publicKey), sender_sign_ik: await rawPub(sign.publicKey), ephemeral_pub: await rawPub(eph.publicKey),
    used_otpk_id: otpk, spk_id: 1765432109, ...(pq ? { pq_key_id: 1765432110, pq_ct: ct } : {}) };
  if (otpk === undefined) delete h.used_otpk_id;
  e.context.__h = h;
  const sig = await e.run(`(async () => new Uint8Array(await crypto.subtle.sign({ name:'ECDSA', hash:'SHA-256' },
    E2E.identityKeys.signKeyPair.privateKey, await _x3dhHeaderSigData(__h))))()`);
  h.sender_sign_sig = b64(sig);
  await e.run('_e2eStampOffer(__h)');
  if (restart) h.restart_sig = b64(new Uint8Array(await webcrypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, sign.privateKey, rand(40))));
  return h;
}
const groupOf = (e, h, format) => { e.context.__h = h; return e.run(`_e2eHeaderLines(__h, 'bobbybob1', ${JSON.stringify(NET)}, ${JSON.stringify(format)})`); };
const decode = (e, text) => { e.context.__w = text; return e.run(`_e2eFragEnvelope(e2eFragGroupOf(__w), 'hdr')`); };
// IRC lines and the bytes this server sends for them (`PRIVMSG <nick> :<text>\r\n`).
const wire = (lines, format) => {
  const texts = format === 'f1' ? lines[0].split(' ') : lines;
  return { lines: texts.length, bytes: texts.reduce((n, t) => n + `PRIVMSG bobbybob1 :${t}\r\n`.length, 0) };
};

test('a real PQXDH offer packs compactly and decodes to the same signed object', async () => {
  const e = engine('alicealic');
  for (const variant of [{}, { otpk: null }, { otpk: undefined }, { pq: false }, { restart: true }, { otpk: 0, restart: true }]) {
    const h = await offer(e, variant);
    e.context.__h = h;
    const bytes = e.run(`_e2eFragEncodeEnv('hdr', __h)`);
    assert.equal(bytes[0], 2, 'the compact form: ' + JSON.stringify(variant));
    const [group] = groupOf(e, h, 'f1');
    const back = decode(e, group);
    assert.ok(back, 'decodes');
    assert.equal(JSON.stringify(back), JSON.stringify(h), 'same keys, order and values');
    e.context.__b = back;
    assert.equal(await e.run('_e2eVerifyOffer(__b)'), true, 'the offer signature verifies on the decoded copy');
    assert.equal(await e.run('_e2eOfferTimeCheck(__b, null)'), '', 'and the date signature');
    // The whole receive path hands that object to the offer handler.
    const seen = [];
    e.context._e2eHandleHeader = async (from, hdr, via) => { seen.push([from, JSON.stringify(hdr), via]); };
    e.context.__w = group;
    const r = await e.run(`e2eDecryptIncoming('bob', 'alicealic', __w, { conn_id: ${JSON.stringify(NET)} })`);
    assert.equal(r.plaintext, null);
    assert.deepEqual(seen, [['bob', JSON.stringify(h), 'irc']]);
  }
});

test('measured: lines and bytes of the offer, legacy fragments vs compact f1', async () => {
  const e = engine('alicealic');
  const h = await offer(e);
  const rows = [];
  for (const learned of [false, true]) {
    if (learned) e.run(`e2eNoteSelfUserhost(${JSON.stringify(NET)}, 30)`);
    const legacy = wire(groupOf(e, h, 'legacy'), 'legacy');
    const f1v1 = (() => { e.context.__h = h; const buf = e.run(`_e2eFragEncodeEnv('hdr', __h, 1)`); e.context.__buf = buf;
      const n = e.run(`_e2eFragCount('hdr', __buf.length, _e2eWireBudget('bobbybob1', ${JSON.stringify(NET)}))`);
      return wire([e.run(`_e2eFragJoin('hdr', __buf, 'AAAAAAAA', ${n})`)], 'f1'); })();
    const compact = wire(groupOf(e, h, 'f1'), 'f1');
    rows.push({ userhost: learned ? 'learned (30)' : 'unknown', legacy, f1v1, compact });
    assert.ok(compact.lines < legacy.lines && compact.bytes < legacy.bytes * 0.75, JSON.stringify({ legacy, compact }));
    assert.ok(compact.bytes < f1v1.bytes, 'smaller than the generic f1 form');
  }
  console.log('# offer size (nick 9, target 9): ' + rows.map(r =>
    `${r.userhost}: legacy ${r.legacy.lines} lines/${r.legacy.bytes} B, generic f1 ${r.f1v1.lines}/${r.f1v1.bytes} B, compact f1 ${r.compact.lines}/${r.compact.bytes} B`).join('; '));
});

test('only the canonical compact form decodes; anything else falls back or is refused', async () => {
  const e = engine();
  const h = await offer(e);
  e.context.__h = h;
  const good = Array.from(e.run(`_e2eFragEncodeEnv('hdr', __h)`));
  const tryBytes = bytes => { e.context.__b = new Uint8Array(bytes);
    const n = e.run(`_e2eFragCount('hdr', __b.length, 400)`);
    return decode(e, e.run(`_e2eFragJoin('hdr', __b, 'AAAAAAAA', ${n})`)); };
  assert.ok(tryBytes(good));
  // flags: both otpk bits, or an unknown bit.
  assert.equal(tryBytes([2, good[1] | 3, ...good.slice(2)]), null);
  assert.equal(tryBytes([2, good[1] | 32, ...good.slice(2)]), null);
  // A key prefix that is not 02/03 (an uncompressed marker, or 00).
  for (const p of [4, 0, 1]) assert.equal(tryBytes([...good.slice(0, 2), p, ...good.slice(3)]), null);
  // x ≥ p (all ones) and an x that is not on the curve (no square root): refused.
  assert.equal(tryBytes([...good.slice(0, 3), ...new Array(32).fill(255), ...good.slice(35)]), null);
  let off = null;
  for (let t = 0; t < 64 && !off; t++) {
    const x = [...good.slice(3, 35)]; x[31] ^= t + 1;
    e.context.__c = new Uint8Array([2, ...x]);
    if (e.run('_e2eP256Expand(__c)') === null) off = x;
  }
  assert.ok(off, 'found an x off the curve');
  assert.equal(tryBytes([...good.slice(0, 3), ...off, ...good.slice(35)]), null);
  // Trailing or missing bytes, a padded varint.
  assert.equal(tryBytes([...good, 0]), null);
  assert.equal(tryBytes(good.slice(0, -1)), null);
  // The other parity of a valid x is another (valid) key: it decodes, but the signature
  // over the offer no longer verifies.
  const flipped = tryBytes([...good.slice(0, 2), good[2] ^ 1, ...good.slice(3)]);
  assert.ok(flipped && flipped.sender_ik !== h.sender_ik);
  e.context.__b = flipped;
  assert.equal(await e.run('_e2eVerifyOffer(__b)'), false);
  // Not of the compact shape: packed in the generic form (version 1), which still decodes.
  for (const odd of [{ ...h, note: 'x' }, { ...h, sender_ik: b64(rand(65)) }, { ...h, sender_sign_sig: b64(rand(71)) }, { ...h, spk_id: -1 }]) {
    e.context.__h = odd;
    assert.equal(e.run(`_e2eFragEncodeEnv('hdr', __h)[0]`), 1);
    const [group] = groupOf(e, odd, 'f1');
    assert.equal(JSON.stringify(decode(e, group)), JSON.stringify(odd));
  }
  // An offer in the generic form (an earlier 0.5.49 draft) still decodes as such.
  e.context.__h = h;
  e.context.__buf = e.run(`_e2eFragEncodeEnv('hdr', __h, 1)`);
  assert.equal(JSON.stringify(decode(e, e.run(`_e2eFragJoin('hdr', __buf, 'AAAAAAAA', 6)`))), JSON.stringify(h));
});

test('P-256 point compression round-trips every key', async () => {
  const e = engine();
  for (let i = 0; i < 200; i++) {
    const k = await webcrypto.subtle.generateKey({ name: 'ECDH', namedCurve: 'P-256' }, true, ['deriveBits']);
    e.context.__k = await rawPub(k.publicKey);
    assert.equal(e.run('_e2eP256Expand(_e2eP256Compress(__k))'), e.context.__k);
  }
  assert.equal(e.run(`_e2eP256Compress(${JSON.stringify(b64(rand(65)))})`), null, 'a random 65-byte string is no key');
});

test('the f1 capability chooses only the form of this one offer', () => {
  const e = engine();
  const k = `@${NET}:bob`;
  e.run(`_e2eNoteOfferF1(${JSON.stringify(k)}, 'EPH1', true)`);
  assert.equal(e.run(`_e2eOfferReadsF1(${JSON.stringify(k)}, {x3dhPending:{ephemeral_pub:'EPH1'}})`), true);
  assert.equal(e.run(`_e2eOfferReadsF1(${JSON.stringify(k)}, {x3dhPending:{ephemeral_pub:'EPH2'}})`), false, 'another offer: legacy');
  assert.equal(e.run(`_e2eOfferReadsF1(${JSON.stringify(k)}, {})`), false, 'no offer pending');
  e.run(`_e2eNoteOfferF1(${JSON.stringify(k)}, 'EPH1', false)`);
  assert.equal(e.run(`_e2eOfferReadsF1(${JSON.stringify(k)}, {x3dhPending:{ephemeral_pub:'EPH1'}})`), false, 'no flag: legacy');
  // Never taken as long-message format evidence.
  assert.equal(e.run('typeof _e2eFmtSeen.size'), 'number');
  assert.equal(e.run('_e2eFmtSeen.size'), 0);
});
