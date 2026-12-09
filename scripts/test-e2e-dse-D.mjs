// DSE group D (vault, keyring, remembered browsers, transport): browser-side proofs.
//   DSE-8-1  an old (v2) keyring must be upgraded at the next unlock — no "Ignore", no "later";
//            accounts that cannot open it get a clear path; v3 accounts are unaffected.
//   DSE-3-3  plain http:// asks once per browser before vault unlock / encryption setup.
//   DSE-3-2  a remembered key opens chats only while the browser is on the account's list,
//            and the owner can remove it from another device.
//   DSE-3-4  this browser's own auto-lock keeps the remembered key; a vault lock removes it
//            and says so.
// Disposable keys and in-memory stores only; no server, no browser.
// Usage: node scripts/test-e2e-dse-D.mjs
import assert from 'node:assert/strict';
import { webcrypto } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import vm from 'node:vm';

const engine = readFileSync(new URL('../static/e2e.js', import.meta.url), 'utf8');
const app = readFileSync(new URL('../static/app.js', import.meta.url), 'utf8');
const USER = 'alice';

// The whole engine in a VM with an in-memory IndexedDB stand-in and a recorded wire.
function engineFixture() {
  const store = new Map();
  const idb = new Map();
  const notices = [];
  const sends = [];
  const timers = [];
  const localStorage = {
    getItem: k => store.has(k) ? store.get(k) : null,
    setItem: (k, v) => store.set(k, String(v)),
    removeItem: k => store.delete(k),
  };
  const context = vm.createContext({
    TextEncoder, TextDecoder, atob, btoa, localStorage, console, crypto: webcrypto, Uint8Array,
    currentUser: USER,
    setTimeout: fn => { timers.push(fn); return timers.length; }, clearTimeout: () => {},
    _isServiceNick: () => false, _dmTarget: nick => nick, getNick: () => USER,
    wsend: frame => { sends.push(frame); return true; },
    sysMsg: (...args) => notices.push(args.join(' ')),
    showToast: msg => notices.push('toast: ' + msg),
  });
  context.window = context;
  const run = code => vm.runInContext(code, context);
  run(engine);
  context.__idb = idb;
  context.__notices = notices;
  // Transactions run synchronously against the map (same shape as test-e2e-remember-device).
  run(`_e2eIdbOp = async (_mode, fn) => {
    const queue = [];
    const req = fn({
      get(key) { const r = {}; queue.push(() => { r.result = __idb.get(key); r.onsuccess?.(); }); return r; },
      put(value, key) { queue.push(() => __idb.set(key, value)); },
      delete(key) { queue.push(() => __idb.delete(key)); },
    });
    while (queue.length) queue.shift()();
    return req?.result;
  };
  _e2eSys = (_t, text) => __notices.push(text);
  _e2eToast = text => __notices.push('toast: ' + text);
  _e2eStatusTarget = () => 'status';
  updateE2EIndicator = () => {};`);
  return { run, context, idb, notices, sends, timers, localStorage };
}
// Values from the VM realm, compared structurally.
const plain = v => JSON.parse(JSON.stringify(v));
const makeKey = () => webcrypto.subtle.generateKey({ name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);

// ── DSE-8-1 ────────────────────────────────────────────────────────────────────

test('DSE-8-1: the unlock that proves the passphrase of a v2 account starts the required upgrade', async () => {
  const f = engineFixture();
  f.run(`globalThis.__calls = []; _e2eRunInteractive = (pass, cont) => { __calls.push(['upgrade', pass, cont]); };
    _e2eRun = () => { __calls.push(['passive']); };`);
  f.run(`e2eNotePassphrase('vault pass')`);   // app.js doUnlock now always notes it
  await f.run(`e2eOnVaultUnlocked({ e2e_pepper: 'cGVwcGVy', vault_verified: true, e2e_migrated: true })`);
  assert.deepEqual(plain(f.run('__calls')), [['upgrade', 'vault pass', true]]);
  assert.equal(f.run('E2E._pendingPass'), null, 'the passphrase is not kept after the reply');
  assert.equal(f.run('E2E._v2UpgradeRequired'), true);
});

test('DSE-8-1: a v3 account (no pepper) is unaffected by the noted passphrase', async () => {
  const f = engineFixture();
  f.run(`globalThis.__calls = []; _e2eRunInteractive = (pass, cont) => { __calls.push(['upgrade', pass, cont]); };
    _e2eRun = () => { __calls.push(['passive']); };`);
  f.run(`e2eNotePassphrase('vault pass')`);
  await f.run(`e2eOnVaultUnlocked({ vault_verified: true, e2e_migrated: true })`);
  assert.deepEqual(plain(f.run('__calls')), [['passive']]);
  assert.equal(f.run('E2E._pendingPass'), null);
});

test('DSE-8-1: the recovery-code prompt of the required upgrade has no "Ignore"', async () => {
  for (const required of [true, false]) {
    const f = engineFixture();
    f.run(`globalThis.__labels = []; _e2ePrompt = async (_m, _v, _masked, cancel, onCancel) => {
      __labels.push(cancel); onCancel?.(); return null; };`);
    assert.equal(await f.run(`_e2eSetupCode(E2E._lockGen, ${required})`), null);
    assert.deepEqual(plain(f.run('__labels')), [required ? 'Not now' : 'Ignore']);
    const ignored = f.localStorage.getItem('cryptirc_e2e_setup_ignored_' + USER);
    if (required) {
      assert.equal(ignored, null, 'postponing never stores "ignored"');
      assert.ok(f.notices.some(n => /Encryption upgrade required/.test(n)), 'says it is required');
    } else assert.notEqual(ignored, null, 'an optional first setup can still be ignored');
  }
});

test('DSE-8-1: an old keyring found without an unlock asks once per page, and says it is required', async () => {
  const f = engineFixture();
  const b64 = n => Buffer.from(webcrypto.getRandomValues(new Uint8Array(n))).toString('base64');
  const blob = 'e2k2.' + btoa(JSON.stringify({ v: 2, it: 600000, s: b64(16), w: b64(60) }));
  f.context.__kr = { type: 'e2e_keyring', blob, migrated: true, has_identity: true, peers: [], channels: [] };
  f.run(`E2E._vaultUp = true; globalThis.__prompts = 0;
    _e2eReq = async () => ({ ...__kr }); _e2eOpenKeys = async () => null;
    e2ePromptDeviceUnlock = async () => { __prompts++; };`);
  await f.run('_e2eBoot(null)');
  assert.equal(f.run('E2E._v2UpgradeRequired'), true);
  assert.ok(f.notices.some(n => /Encryption upgrade required/.test(n)));
  for (const t of f.timers.splice(0)) t();
  assert.equal(f.run('__prompts'), 1, 'the vault passphrase is asked for right away');
  await f.run('_e2eBoot(null)');
  for (const t of f.timers.splice(0)) t();
  assert.equal(f.run('__prompts'), 1, 'once per page');
});

test('DSE-8-1: the upgrade dialog is not optional wording, and a locked-out account gets a path', () => {
  assert.match(engine, /Encryption upgrade required\.\\n\\nThis account still uses an old encryption keyring/);
  assert.doesNotMatch(engine, /Upgrade this older encryption keyring\?/);
  const f = engineFixture();
  assert.match(f.run('E2E_V2_UPGRADE_LOCKED_OUT'), /e2e\/<your account>\/ folder/);
  assert.match(f.run('E2E_V2_ROTATE_IDENTITY'), /\/encrypt reset-identity/);
});

test('DSE-8-1: the identity-rotation advice stays until the identity was replaced', () => {
  const f = engineFixture();
  f.run(`E2E.state = { idfp: 'old-identity' };`);
  assert.equal(f.run(`_e2eLegacyIdentityStillInUse('${USER}')`), true);
  assert.equal(f.run(`_e2eLegacyIdentityStillInUse('${USER}')`), true);
  f.run(`E2E.state.idfp = 'new-identity';`);   // /encrypt reset-identity
  assert.equal(f.run(`_e2eLegacyIdentityStillInUse('${USER}')`), false);
});

// ── DSE-3-3 ────────────────────────────────────────────────────────────────────

function appFns(names, extra = {}) {
  const ctx = vm.createContext({ JSON, console, ...extra });
  for (const name of names) {
    const start = app.search(new RegExp(`^(?:async )?function ${name}\\(`, 'm'));
    assert.notEqual(start, -1, name);
    vm.runInContext(app.slice(start, app.indexOf('\n}', start) + 2), ctx);
  }
  return ctx;
}
const httpConsts = () => app.match(/^const _HTTP_ACK_KEY=.*$/m)[0] + '\nlet _httpAckAsking=null;';

test('DSE-3-3: which pages count as unencrypted transport', () => {
  const ctx = appFns(['insecureTransport']);
  const at = (protocol, hostname) => ctx.insecureTransport({ protocol, hostname });
  assert.equal(at('http:', 'chat.example.org'), true);
  assert.equal(at('http:', '192.168.1.20'), true);
  assert.equal(at('https:', 'chat.example.org'), false);
  for (const h of ['localhost', '127.0.0.1', '127.1.2.3', '[::1]', 'abcdefghijklmnop.onion', 'chat.i2p', 'x.localhost'])
    assert.equal(at('http:', h), false, h);
});

test('DSE-3-3: the warning is accepted once per browser; declining sends nothing', async () => {
  const store = new Map();
  const asked = [];
  let answer = false;
  const ctx = appFns(['insecureTransport', '_httpAcked', '_noteHttpAck', 'confirmInsecureTransport'], {
    location: { protocol: 'http:', hostname: 'chat.example.org', host: 'chat.example.org:8080' },
    localStorage: { getItem: k => store.get(k) ?? null, setItem: (k, v) => store.set(k, String(v)) },
    customConfirm: async msg => { asked.push(msg); return answer; },
  });
  vm.runInContext(httpConsts(), ctx);
  assert.equal(await ctx.confirmInsecureTransport(), false);
  assert.match(asked[0], /not encrypted/);
  answer = true;
  assert.equal(await ctx.confirmInsecureTransport(), true);
  assert.equal(await ctx.confirmInsecureTransport(), true);
  assert.equal(asked.length, 2, 'asked once more, then remembered for this browser');
  assert.equal(store.get('cryptirc_http_ack'), JSON.stringify(['chat.example.org:8080']));
  assert.match(app, /_CRYPTIRC_KEEP_KEYS=new Set\(\[[^\]]*'cryptirc_http_ack'/, 'kept across sign-out like other device settings');
});

test('DSE-3-3: vault unlock on http:// warns first and continues on the second Unlock (and notes the passphrase for DSE-8-1)', async () => {
  const sent = [], noted = [], acked = [];
  const el = { value: '', textContent: '', classList: { contains: () => false } };
  const ctx = appFns(['doUnlock'], {
    document: { getElementById: () => el }, location: { host: 'chat.example.org' },
    _httpAcked: () => acked.length > 0, insecureTransport: () => true, _noteHttpAck: () => acked.push(1),
    e2eNotePassphrase: p => noted.push(p), e2eOnVaultError: () => {},
    wsend: m => { sent.push(m); return true; },
    _vaultUnlockForEncryption: false, _deviceLocked: false, _devLockFlag: () => false, window: {},
  });
  vm.runInContext('var _devUnlockPending = 0, _httpUnlockWarned = false;', ctx);
  el.value = 'secret';
  await ctx.doUnlock();
  assert.deepEqual(sent, [], 'the first Unlock only warns: nothing is sent');
  assert.match(el.textContent, /not encrypted/);
  assert.equal(el.value, 'secret', 'the typed passphrase waits in the field');
  await ctx.doUnlock();
  assert.deepEqual(plain(sent), [{ type: 'unlock_vault', passphrase: 'secret' }]);
  assert.deepEqual(noted, ['secret']);
  assert.equal(acked.length, 1, 'remembered for this browser');
  assert.equal(el.value, '', 'the passphrase never stays in the field after sending');
  el.value = 'again';
  await ctx.doUnlock();
  assert.equal(sent.length, 2, 'not asked again');
});

test('DSE-3-3: the E2E passphrase proof and encryption setup ask too', async () => {
  const f = engineFixture();
  f.run(`globalThis.__prompted = 0; confirmInsecureTransport = async () => false;
    _e2ePrompt = async () => { __prompted++; return 'pass'; };`);
  await f.run('_e2eProveVault(E2E._lockGen, "Enter your vault passphrase")');
  assert.equal(f.run('__prompted'), 0);
  assert.equal(f.sends.length, 0);
  assert.match(engine, /typeof confirmInsecureTransport === 'function' && !\(await confirmInsecureTransport\(\)\)\) \|\| _e2eBootStale\(gen\)\) return null;\n    const code = await _e2eSetupCode/);
});

// ── DSE-3-2 ────────────────────────────────────────────────────────────────────

// r2 (DSE-3-2, server-enforced): the saved copy is sealed ({ v:4, dev, l, w }) and opens
// only with the secret the server releases for a listed browser (test-e2e-r2-H.mjs has
// the full set). These two tests replace the round-1 client-side list check.
const SECRET = Buffer.from(webcrypto.getRandomValues(new Uint8Array(32))).toString('base64');
test('DSE-3-2: a saved key opens chats only while the browser is still on the list', async () => {
  const f = engineFixture();
  const master = webcrypto.getRandomValues(new Uint8Array(32));
  const rec = await f.run(`_e2eSealRemembered(new Uint8Array([${master}]), '${SECRET}', '${USER}', 'dddddddddddddddddddddd')`);
  const cases = [
    [{ ok: false }, 'revoked', 'removed by the owner'],
    [{ ok: true, secret: SECRET }, 'ok', 'still listed'],
    [{ ok: false, error: true }, 'unavailable', 'registry unreadable: unknown, not removed'],
    [null, 'unavailable', 'no answer: unknown, not removed'],
  ];
  for (const [reply, status, why] of cases) {
    f.context.__reply = reply;
    f.run(`globalThis.__asked = []; _e2eReq = async (msg) => { __asked.push(msg); return __reply && { ...__reply, id: msg.id }; };`);
    f.context.__rec = rec;
    assert.equal((await f.run(`_e2eOpenRemembered('${USER}', __rec, E2E._lockGen)`)).status, status, why);
    assert.deepEqual(plain(f.run('__asked[0]')), { type: 'e2e_device_secret', id: 'dddddddddddddddddddddd' });
  }
});

test('DSE-3-2: auto-open of a removed browser falls back to the recovery code and deletes the key', async () => {
  const f = engineFixture();
  const master = webcrypto.getRandomValues(new Uint8Array(32));
  const blob = await f.run(`(async () => _e2eWrapKeyring(new Uint8Array([${master}]), null, 'A'.repeat(43), '${USER}'))()`);
  const pin = await f.run(`_e2eKeyringPin(${JSON.stringify(blob)})`);
  const rec = await f.run(`_e2eSealRemembered(new Uint8Array([${master}]), '${SECRET}', '${USER}', 'dddddddddddddddddddddd')`);
  for (const ok of [true, false]) {
    f.idb.set('pin:' + USER, { ...pin, previous: false });
    f.idb.set('m:' + USER, rec);
    f.context.__ok = ok;
    f.run(`_e2eReq = async (msg) => ({ type: 'e2e_device_secret', id: msg.id, ok: __ok, secret: __ok ? '${SECRET}' : undefined });
      _e2eDev = () => ({ st: '', seq: 0 }); E2E._lockReason = null; E2E.e2eEncKey = null;`);
    const opened = await f.run(`_e2eOpenKeys({ blob: ${JSON.stringify(blob)}, migrated: true }, '${USER}', E2E._lockGen, null, false)`);
    if (ok) {
      f.context.__k = opened.keys.k;
      assert.equal(await f.run(`_e2eKeyringCheck(${JSON.stringify(blob)}, __k, '${USER}')`), true, 'a listed browser still opens without the recovery code');
      assert.equal(f.run('E2E._openedFromRemembered'), true);
    } else {
      assert.equal(opened, null, 'no automatic unlock');
      assert.equal(f.idb.has('m:' + USER), false, 'the saved key is deleted');
      assert.ok(f.notices.some(n => /no longer remembers encrypted chats/.test(n)));
    }
  }
});

test('DSE-3-2: a removal from another device reaches the right browser and locks a key opened from it', async () => {
  const f = engineFixture();
  const mine = 'mmmmmmmmmmmmmmmmmmmmmm', other = 'oooooooooooooooooooooo';
  const reset = async () => {
    f.idb.set('m:' + USER, { v: 3, k: await makeKey(), optIn: true, dev: mine });
    f.run(`E2E.keyReady = true; E2E.e2eEncKey = {}; E2E._openedFromRemembered = true; E2E._bootPhase = 'ready';`);
  };
  await reset();
  await f.run(`_e2eOnDeviceRevoked({ id: '${other}', count: 1 })`);
  assert.equal(f.idb.has('m:' + USER), true, 'another browser was removed');
  await f.run(`_e2eOnDeviceRevoked({ keep: '${mine}', count: 1 })`);
  assert.equal(f.idb.has('m:' + USER), true, '"all others" from this browser keeps it');
  await f.run(`_e2eOnDeviceRevoked({ id: '${mine}', count: 1 })`);
  assert.equal(f.idb.has('m:' + USER), false);
  assert.equal(f.run('E2E.keyReady'), false, 'chats opened from the removed key are locked here');
  assert.equal(f.run('E2E._bootPhase'), 'locked');
  await reset();
  await f.run(`_e2eOnDeviceRevoked({ keep: '${other}', count: 2 })`);
  assert.equal(f.idb.has('m:' + USER), false, '"all others" from another browser removes this one');
  // A key saved before the list existed is covered by "all others" as well.
  f.idb.set('m:' + USER, { v: 3, k: await makeKey(), optIn: true });
  await f.run(`_e2eOnDeviceRevoked({ keep: '${other}', count: 1 })`);
  assert.equal(f.idb.has('m:' + USER), false);
});

test('DSE-3-2: forgetting other browsers keeps this one; the commands exist', async () => {
  const f = engineFixture();
  f.idb.set('m:' + USER, { v: 3, k: await makeKey(), optIn: true, dev: 'mmmmmmmmmmmmmmmmmmmmmm' });
  f.run(`globalThis.__asked = []; _e2eReq = async (msg, type, _t, match) => {
    __asked.push(msg); const ev = { type, keep: msg.keep, count: 3 }; return match(ev) ? ev : null; };`);
  assert.equal(await f.run('e2eForgetRememberedDevices(null)'), 3);
  assert.deepEqual(plain(f.run('__asked[0]')), { type: 'e2e_device_revoke', keep: 'mmmmmmmmmmmmmmmmmmmmmm' });
  assert.match(engine, /case 'devices': \{/);
  assert.match(engine, /case 'forget-device': \{/);
});

// ── DSE-3-4 ────────────────────────────────────────────────────────────────────

test('DSE-3-4: this browser\'s auto-lock keeps the remembered key; a vault lock removes it and says so', async () => {
  const f = engineFixture();
  f.run(`_e2eDevSessWipe = async () => {}; globalThis.__ws = []; _e2eWs = async m => { __ws.push(m); return true; };`);
  f.idb.set('m:' + USER, { v: 3, k: await makeKey(), optIn: true, dev: 'mmmmmmmmmmmmmmmmmmmmmm' });
  f.run(`E2E._vaultUp = true;`);
  await f.run('e2eOnVaultLocked({ deviceOnly: true })');
  assert.equal(f.idb.has('m:' + USER), true, 'device auto-lock keeps it');
  f.run(`E2E._vaultUp = true;`);
  await f.run('e2eOnVaultLocked()');
  assert.equal(f.idb.has('m:' + USER), false, 'a vault lock removes it');
  assert.ok(f.notices.some(n => /vault was locked, so this browser no longer remembers/.test(n)), 'and says so');
  assert.deepEqual(plain(f.run('__ws')), [{ type: 'e2e_device_revoke', id: 'mmmmmmmmmmmmmmmmmmmmmm' }],
    'and leaves the account\'s list of remembered browsers');
});
