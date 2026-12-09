// DSE group E: clear-text leak paths in the browser client.
//  - DSE-6-1: an upload re-checks its chat before every chunk and before the finalize.
//  - DSE-6-2: lookups (/gif, /ud, /w, /wiki, …) ask before sending a query out of an encrypted chat.
//  - DSE-6-3: E2E plaintext (typed lines, Notices, blocked PMs, monitor) is sealed at rest.
// The functions under test are taken from static/app.js and static/e2e.js and run in a vm
// with stubs. Usage: node scripts/test-e2e-dse-E.mjs
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import vm from 'node:vm';
import { webcrypto } from 'node:crypto';

const app = readFileSync(new URL('../static/app.js', import.meta.url), 'utf8');
const engine = readFileSync(new URL('../static/e2e.js', import.meta.url), 'utf8');

// A top-level function declaration: one line, or up to the first "}" at column 0.
function fn(src, name) {
  const at = src.search(new RegExp(`^(?:async )?function ${name}\\(`, 'm'));
  assert.notEqual(at, -1, name);
  const eol = src.indexOf('\n', at);
  const first = src.slice(at, eol);
  const open = (first.match(/\{/g) || []).length, close = (first.match(/\}/g) || []).length;
  const code = open && open === close ? first : src.slice(at, src.indexOf('\n}', at) + 2);
  new vm.Script(code);   // must parse on its own
  return code;
}
// Source between two markers (the first marker included, the second not).
function between(src, from, to) {
  const a = src.indexOf(from); assert.notEqual(a, -1, from);
  const b = src.indexOf(to, a); assert.notEqual(b, -1, to);
  return src.slice(a, b);
}
const line = (src, start) => { const a = src.indexOf(start); assert.notEqual(a, -1, start); return src.slice(a, src.indexOf('\n', a)); };
const flush = async ctx => { for (let i = 0; i < 5; i++) { await vm.runInContext('_sealChain', ctx); await new Promise(r => setImmediate(r)); } };

// ── DSE-6-3 ──────────────────────────────────────────────────────────────────
const SEAL_SCRIPT = [
  line(app, "const _E2E_HIDDEN_TEXT="),
  fn(app, 'redactSensitive'),
  between(app, '// ── DSE-6-3: E2E plaintext on this device is sealed at rest', 'let inputHistory=[], historyIdx=-1;'),
  'let inputHistory=[], historyIdx=-1;',
  line(app, "try{inputHistory=(JSON.parse(localStorage.getItem('cryptirc_input_history')"),
  line(app, 'const _histLocal=new Set(), _HIST_LOCAL_LIMIT='),
  line(app, 'const _histSignalHeld=new Map();'),
  ...['_rememberHistorySignalHold', '_histLoadLocalSnapshot', '_saveHistLocal', '_histLocalSnapshot',
      '_persistClearHistory', '_histSealSnapshot', '_histMergeSealed', '_histSealRestore', '_keepLocalE2eText',
      '_pmBlockedStored', 'loadPmBlocked', '_storePmBlocked', '_pmBlockedSealSnapshot', '_pmBlockedSealRestore',
      'savePmBlocked', 'recordBlockedPm', 'clearPmBlocked',
      'capNotices', 'validNotices', 'syncLocalNotices', 'storeNotices', '_noticesSealSnapshot', '_noticesSealRestore',
      'noticeIdentity', '_monitorStored', 'loadMonitor', '_storeMonitor', '_monitorSealSnapshot', '_monitorSealRestore',
      'saveMonitor'].map(n => fn(app, n)),
  line(app, "try{ _histLoadLocalSnapshot(JSON.parse(localStorage.getItem('cryptirc_input_history_local')"),
  line(app, 'const PM_BLOCKED_MAX ='), line(app, 'const PM_BLOCKED_PER_SENDER ='),
  line(app, 'let _pmBlockedPlain='), line(app, 'const _pmBlockedKey='),
  'let mentionsList=[]; let _noticesTs=0,_noticesClearTs=0; const MAX_NOTICES=100;',
  line(app, 'let _monitorPlain='),
  'syncLocalNotices(true);',
  ...['_e2eGcmEnc', '_e2eGcmDec', 'base64ToBytes', 'bytesToBase64', 'concat'].map(n => fn(engine, n)),
].join('\n');

async function sealFixture(store = new Map(), { user = 'alice', key = null } = {}) {
  const localStorage = {
    getItem: k => store.has(k) ? store.get(k) : null,
    setItem: (k, v) => store.set(k, String(v)),
    removeItem: k => store.delete(k),
  };
  const ctx = vm.createContext({
    TextEncoder, TextDecoder, atob, btoa, localStorage, console, crypto: webcrypto,
    currentUser: user, setImmediate, Date, Math,
    savePrefsToServer: () => {}, document: { getElementById: () => null },
    addEventListener: () => {},
  });
  ctx.window = ctx;
  ctx.E2E = { keyReady: false, e2eEncKey: null };
  vm.runInContext(SEAL_SCRIPT, ctx);
  const f = {
    ctx, store, run: code => vm.runInContext(code, ctx),
    async ready(k) { ctx.E2E.keyReady = true; ctx.E2E.e2eEncKey = k; f.run('_sealRestoreAll()'); await flush(ctx); },
    lock() { ctx.E2E.keyReady = false; ctx.E2E.e2eEncKey = null; },
    // What handleInput does for a line: E2E lines are marked local-only first.
    type(text, e2e) { ctx.__t = text; f.run(`${e2e ? '_histLocal.add(__t);' : ''} inputHistory.push(__t); _saveHistLocal();`); },
    disk: () => [...store.values()].join('\n'),
  };
  if (key) await f.ready(key);
  return f;
}
const newKey = () => webcrypto.subtle.generateKey({ name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);

test('DSE-6-3: lines typed into an encrypted chat are stored sealed, and come back after a reload', async () => {
  const key = await newKey();
  const a = await sealFixture(new Map(), { key });
  a.type('/join #plain', false);
  a.type('meet at the old mill at 5', true);
  a.type('ordinary channel line', false);
  await flush(a.ctx);
  assert.ok(!a.disk().includes('old mill'), 'no E2E plaintext anywhere in localStorage');
  assert.deepEqual(JSON.parse(a.store.get('cryptirc_input_history')), ['/join #plain', 'ordinary channel line']);
  assert.ok(a.store.get('cryptirc_sealed_hist'), 'a sealed copy exists');
  assert.equal(a.store.get('cryptirc_input_history_local'), undefined);

  // Reload: before the key is available only the ordinary lines are there.
  const b = await sealFixture(a.store);
  assert.deepEqual([...b.run('inputHistory')], ['/join #plain', 'ordinary channel line']);
  b.type('typed before unlock', false);
  await flush(b.ctx);
  await b.ready(key);
  assert.deepEqual([...b.run('inputHistory')], ['/join #plain', 'meet at the old mill at 5', 'ordinary channel line', 'typed before unlock']);
  assert.equal(b.run('_histLocal.has("meet at the old mill at 5")'), true, 'still local-only (never synced)');
  assert.ok(!b.disk().includes('old mill'));
  // A second open (lock, unlock) does not duplicate anything.
  b.lock(); await b.ready(key);
  assert.equal(b.run('inputHistory.length'), 4);
});

test('DSE-6-3: with the E2E key unavailable, E2E lines stay in memory only; another key cannot open the seal', async () => {
  const a = await sealFixture();
  a.type('secret while locked', true);
  await flush(a.ctx);
  assert.ok(!a.disk().includes('secret while locked'));
  assert.equal(a.run('inputHistory.includes("secret while locked")'), true, 'recall in this session still works');

  const key = await newKey();
  const b = await sealFixture(new Map(), { key });
  b.type('sealed line', true); await flush(b.ctx);
  const c = await sealFixture(b.store, { key: await newKey() });
  assert.equal(c.run('inputHistory.includes("sealed line")'), false);
});

test('DSE-6-3: an older build\'s clear copies are moved under the seal once the key is open', async () => {
  const store = new Map([
    ['cryptirc_input_history', JSON.stringify(['a', 'legacy secret', 'b'])],
    ['cryptirc_input_history_local', JSON.stringify(['legacy secret'])],
    ['cryptirc_mentions', JSON.stringify([{ type: 'mention', conn_id: 'c', target: '#e', from: 'bob', text: 'legacy mention', ts: 1, enc: true }])],
    ['cryptirc_pm_blocked', JSON.stringify([{ conn_id: 'c', from: 'eve', text: 'legacy pm', ts: Math.floor(Date.now() / 1000), enc: true }])],
  ]);
  const key = await newKey();
  const a = await sealFixture(store);
  assert.deepEqual([...a.run('inputHistory')], ['a', 'legacy secret', 'b'], 'recall still works before unlock');
  await a.ready(key);
  a.run('storeNotices(1,0); savePmBlocked(loadPmBlocked());'); await flush(a.ctx);
  assert.ok(!/legacy (secret|mention|pm)/.test(a.disk()), a.disk());
  assert.equal(store.get('cryptirc_input_history_local'), undefined);
  const b = await sealFixture(store, { key });
  assert.deepEqual([...b.run('inputHistory')], ['a', 'legacy secret', 'b']);
  assert.equal(b.run('mentionsList[0].text'), 'legacy mention');
  assert.equal(b.run('loadPmBlocked()[0].text'), 'legacy pm');
});

test('DSE-6-3: decrypted Notices, blocked-PM bodies and monitor messages are placeholders on disk', async () => {
  const key = await newKey();
  const a = await sealFixture(new Map(), { key });
  a.run(`mentionsList.unshift({type:'mention',conn_id:'c',target:'#enc',from:'bob',text:'alice: the code is 4422',ts:5,enc:true},
                              {type:'mention',conn_id:'c',target:'#open',from:'carl',text:'alice: plain hello',ts:6});
         storeNotices(10,0);
         const now=Math.floor(Date.now()/1000);
         recordBlockedPm('c','mallory','encrypted pm body',now,true);
         recordBlockedPm('c','spam','plain spam body',now,false);
         saveMonitor({dave:{lastMsg:'encrypted last words',lastMsgEnc:true,lastSeen:9},erin:{lastMsg:'plain last words',lastSeen:9}});`);
  await flush(a.ctx);
  const disk = a.disk();
  for (const secret of ['4422', 'encrypted pm body', 'encrypted last words']) assert.ok(!disk.includes(secret), secret);
  for (const clear of ['plain hello', 'plain spam body', 'plain last words']) assert.ok(disk.includes(clear), clear);
  // In this tab everything still reads as before.
  assert.equal(a.run('mentionsList[0].text'), 'alice: the code is 4422');
  assert.equal(a.run('loadPmBlocked().find(e=>e.from==="mallory").text'), 'encrypted pm body');
  assert.equal(a.run('loadMonitor().dave.lastMsg'), 'encrypted last words');
  assert.equal(a.run('loadMonitor().dave.lastMsgHidden'), undefined);

  // After a reload: placeholders until the key is open, then the text is back.
  const b = await sealFixture(a.store);
  assert.equal(b.run('mentionsList[0].e2eHidden'), true);
  assert.equal(b.run('loadMonitor().dave.lastMsgHidden'), true);
  await b.ready(key);
  assert.equal(b.run('mentionsList[0].text'), 'alice: the code is 4422');
  assert.equal(b.run('mentionsList[0].e2eHidden'), undefined);
  assert.equal(b.run('loadPmBlocked().find(e=>e.from==="mallory").text'), 'encrypted pm body');
  assert.equal(b.run('loadMonitor().dave.lastMsg'), 'encrypted last words');
  // Clearing the blocked log drops its sealed copy too.
  b.run('clearPmBlocked()'); await flush(b.ctx);
  assert.equal(b.store.get('cryptirc_sealed_pmBlocked'), undefined);
});

// ── DSE-6-1 (client) ─────────────────────────────────────────────────────────
const UPLOAD_SCRIPT = [
  "const CHAN_LIST_CONN='__chanlist'; const UPLOAD_CHUNK_BYTES=4, UPLOAD_RETRY_MS=1, UPLOAD_RETRY_MAX_MS=2;",
  'const UPLOAD_MAX_SERVER_FAILS=3, UPLOAD_MAX_NET_FAILS=3, UPLOAD_MAX_READ_FAILS=1; const _uploads={}, _uploadJobs={};',
  line(app, "const UPLOAD_NOW_ENCRYPTED="),
  ...['_chatPublicContentState', '_uploadSourceState', '_uploadSourceGate', '_uploadStatusRec', '_uploadDropLocal',
      '_uploadAbort', '_uploadPark', 'runUploadLoop'].map(n => fn(app, n)),
].join('\n');

function uploadFixture(states) {
  const calls = [];
  let chunks = 0, server = 0;
  const ctx = vm.createContext({
    console, setTimeout, Blob, JSON, Math, Date, Promise, String,
    navigator: { onLine: true },
    _e2eEngineOk: () => true,
    e2eExplicitPending: () => false,
    // The chat's encryption state, by how many chunks the server already took.
    e2eTargetState: () => states(chunks),
    _uploadBase: () => '', _uploadAuthHeader: () => ({}),
    idbGetFile: async () => null, idbDeleteFile: async () => {},
    _upcFlagHas: () => false, _upcFlagClear: () => {}, _uploadRevokePreview: () => {},
    _uploadRerender: () => {}, isUploadsActive: () => false, renderChat: () => {}, renderSidebar: () => {},
    showToast: m => calls.push(['toast', m]), _autoSendUploadLink: async () => {},
    fetch: async (url, opt) => {
      calls.push([url.replace(/\?.*$/, ''), opt?.body?.size ?? opt?.body ?? '']);
      const json = d => ({ ok: true, status: 200, json: async () => d });
      if (url.startsWith('/upload/status/')) return json({ status: 'uploading', progress_bytes: server });
      if (url.startsWith('/upload/chunk/')) { server += opt.body.size; chunks++; return json({ progress_bytes: server }); }
      if (url.startsWith('/upload/finalize/')) return json({ status: 'done', url: '/pub/x' });
      return json({});
    },
  });
  vm.runInContext(UPLOAD_SCRIPT, ctx);
  ctx.__file = new Blob(['0123456789ab']);   // three 4-byte chunks
  vm.runInContext(`_uploads.u1={id:'u1',status:'uploading',source_conn_id:'c',source_target:'bob'};
    _uploadJobs.u1={canceled:false,file:__file,lastTickAt:0,lastTickBytes:0,speed:0};`, ctx);
  return { ctx, calls, run: () => vm.runInContext("runUploadLoop('u1')", ctx) };
}
const PLAIN = { mode: 'none' }, ENC = { mode: 'signal' }, CHECKING = { mode: 'blocked', discovery: true };

test('DSE-6-1: a plain chat uploads every chunk and finalizes (unchanged)', async () => {
  const f = uploadFixture(() => PLAIN);
  await f.run();
  assert.deepEqual(f.calls.map(c => c[0]), ['/upload/status/u1', '/upload/chunk/u1', '/upload/chunk/u1', '/upload/chunk/u1', '/upload/finalize/u1']);
});

test('DSE-6-1: the chat turning encrypted mid-upload stops the upload before the next chunk', async () => {
  const f = uploadFixture(n => n >= 1 ? ENC : PLAIN);
  await f.run();
  const urls = f.calls.map(c => c[0]);
  assert.equal(urls.filter(u => u === '/upload/chunk/u1').length, 1);
  assert.ok(!urls.includes('/upload/finalize/u1'));
  assert.ok(urls.includes('/upload/error/u1'), 'the server is told, so it drops the staged bytes');
  assert.match(f.calls.find(c => c[0] === 'toast')[1], /now end-to-end encrypted/);
  assert.equal(vm.runInContext('_uploadJobs.u1', f.ctx), undefined);
});

test('DSE-6-1: encrypted just before the finalize → no finalize; still checking → held, not sent', async () => {
  const f = uploadFixture(n => n >= 3 ? ENC : PLAIN);
  await f.run();
  assert.ok(!f.calls.some(c => c[0] === '/upload/finalize/u1'));
  assert.ok(f.calls.some(c => c[0] === '/upload/error/u1'));
  let polls = 0;
  const g = uploadFixture(() => (++polls < 4 ? CHECKING : PLAIN));
  await g.run();
  assert.ok(polls >= 4, 'it waited for the answer');
  assert.ok(g.calls.some(c => c[0] === '/upload/finalize/u1'));
});

test('DSE-6-1: a 403 from the finalize (the server saw the encryption first) fails the upload at once', async () => {
  const f = uploadFixture(() => PLAIN);
  const realFetch = f.ctx.fetch;
  f.ctx.fetch = async (url, opt) => url.startsWith('/upload/finalize/')
    ? (f.calls.push([url]), { ok: false, status: 403, json: async () => ({ error: 'This chat is now end-to-end encrypted, so the file was not stored on the server' }) })
    : realFetch(url, opt);
  await f.run();
  assert.equal(f.calls.filter(c => c[0] === '/upload/finalize/u1').length, 1, 'not retried');
  assert.ok(f.calls.some(c => c[0] === '/upload/error/u1'));
});

// ── DSE-6-2 ──────────────────────────────────────────────────────────────────
function lookupFixture({ known = true, encrypted = [] } = {}) {
  const shown = [], asked = [];
  const ctx = vm.createContext({
    CHAN_LIST_CONN: '__chanlist', isUploadsConn: c => c === '__sys',
    _e2eKnown: () => known, _isE2eConversation: t => encrypted.includes(t),
    customConfirm: async (m) => { asked.push(m); return ctx.__answer; },
    sysMsg: (...a) => shown.push(a), _gifProviderLabel: () => 'Giphy', _giphyKey: () => '',
  });
  vm.runInContext(['translationProtected', '_lookupProtected', '_lookupConfirmed', '_gifLookupService'].map(n => fn(app, n)).join('\n'), ctx);
  return { ctx, shown, asked, ask: (cid, t, svc) => vm.runInContext(`_lookupConfirmed(${JSON.stringify(cid)},${JSON.stringify(t)},${JSON.stringify(svc)})`, ctx) };
}

test('DSE-6-2: a lookup from an encrypted chat asks first, naming the service; plain chats do not ask', async () => {
  const f = lookupFixture({ encrypted: ['bob'] });
  assert.equal(await f.ask('c', '#open', 'Urban Dictionary'), true);
  assert.equal(await f.ask('c', 'status', 'Urban Dictionary'), true);
  assert.equal(f.asked.length, 0);
  f.ctx.__answer = false;
  assert.equal(await f.ask('c', 'bob', 'your CryptIRC server and wttr.in'), false);
  assert.match(f.asked[0], /end-to-end encrypted.*your CryptIRC server and wttr\.in/);
  f.ctx.__answer = true;
  assert.equal(await f.ask('c', 'bob', 'Urban Dictionary'), true);
  // Encryption state not known yet: refused, nothing asked or sent.
  const g = lookupFixture({ known: false });
  assert.equal(await g.ask('c', '#open', 'Wikipedia'), false);
  assert.equal(g.asked.length, 0);
  assert.equal(vm.runInContext('_gifLookupService()', f.ctx), 'your CryptIRC server and Giphy');
});

test('DSE-6-2: every lookup command asks before its query leaves; the live GIF picker is off in encrypted chats', () => {
  const at = app.indexOf("case 'GIPHY': case 'GIF':");
  const cases = app.slice(at, app.indexOf("case 'JOKE':", at));
  const check = (label, sink) => {
    const c = cases.indexOf(label); assert.notEqual(c, -1, label);
    const s = cases.indexOf(sink, c), g = cases.indexOf('_lookupConfirmed(', c);
    assert.ok(g > c && s > g, `${label}: confirm before ${sink}`);
  };
  check("case 'GIPHY': case 'GIF':", 'giphyFetchTop(q)');
  check("case 'UD': case 'URBAN':", 'fetch(`https://api.urbandictionary.com');
  for (const [label, bot] of [["case 'W': case 'WEATHER':", 'weather'], ["case 'WIKI':", 'wiki'], ["case 'DEFINE': case 'DICT':", 'define'],
    ["case 'CRYPTO': case 'PRICE':", 'crypto'], ["case 'WTIME':", 'time'], ["case 'CC': case 'CURRENCY':", 'cc'], ["case 'AI':", 'ai']])
    check(label, `bot:'${bot}'`);
  check("case 'AIDO':", "type:'ai_do'");
  const picker = app.slice(app.indexOf("inp.addEventListener('input',()=>{\n    // Cancel any pending search"), app.indexOf('debounceTimer=setTimeout(()=>search(q),300);'));
  assert.match(picker, /_lookupProtected\(active\?\.conn_id,active\?\.target\)/);
  const search = fn(app.slice(app.indexOf('  async function search(q){')).replace(/^ {2}/gm, ''), 'search');
  assert.ok(search.indexOf('_lookupProtected(') < search.indexOf('giphyFetchList('));
});
