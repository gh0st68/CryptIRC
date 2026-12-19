// Search filters: app.js's twin of src/search.rs against the shared cases
// (scripts/fixtures/search-filter-cases.json, also run by `cargo test search::`), and the
// query parser (_srchParse). Runs the ==search-core== block of app.js on its own.
import fs from 'node:fs';
import path from 'node:path';
import {fileURLToPath} from 'node:url';

const root = path.dirname(fileURLToPath(import.meta.url));
const app = fs.readFileSync(path.join(root, '../static/app.js'), 'utf8');
const a = app.indexOf('// ==search-core==');
const b = app.indexOf('// ==/search-core==');
if (a < 0 || b < a) throw new Error('search-core block not found in app.js');
const core = new Function(app.slice(a, b) + '\nreturn {_srchParse,_srchCleanFilter,_srchMatches,_srchFindLinks,_srchDate};')();
const fx = JSON.parse(fs.readFileSync(path.join(root, 'fixtures/search-filter-cases.json'), 'utf8'));

let pass = 0, fail = 0;
const ok = (name, cond, extra) => { if (cond) pass++; else { fail++; console.log('FAIL', name, extra ?? ''); } };

for (const c of fx.cases) {
  const r = core._srchCleanFilter(c.filter);
  ok('case accepted: ' + c.name, r.ok, r.error);
  if (r.ok) ok('case: ' + c.name, core._srchMatches(r.f, c.from, c.text, c.ts ?? 0, c.mapping) === c.expect);
}
for (const c of fx.links) {
  const got = core._srchFindLinks(c.text).map(l => [l.host, l.ext]);
  ok('links of ' + JSON.stringify(c.text), JSON.stringify(got) === JSON.stringify(c.links), JSON.stringify(got));
}
for (const c of fx.refused) ok('refused: ' + c.name, !core._srchCleanFilter(c.filter).ok);

// The parser.
const now = new Date(2026, 11, 18, 15, 30).getTime();   // 18 Dec 2026, 15:30 local
const P = q => core._srchParse(q, now);
const sec = d => Math.floor(d.getTime() / 1000);
let p = P('rust compiler');
ok('plain words are one phrase', JSON.stringify(p.wire.text) === '["rust compiler"]');
ok('a quote also splits adjacent unquoted words', JSON.stringify(P('rust"exact phrase"compiler').wire.text)==='["rust","exact phrase","compiler"]');
p = P('rust from:bob compiler');
ok('a filter splits phrases', JSON.stringify(p.wire.text) === '["rust","compiler"]' && JSON.stringify(p.wire.from) === '["bob"]');
p = P('from:gh0st68 "rust compiler" -wip -from:bot has:links domain:github.com mentions:@zed in:#general');
ok('everything parsed', JSON.stringify(p.wire) === JSON.stringify({
  text: ['rust compiler'], not_text: ['wip'], from: ['gh0st68'], not_from: ['bot'], mentions: ['zed'], has: ['link'], domains: ['github.com'], since: null, until: null, in_chat: true,
}) && JSON.stringify(p.ins) === '["#general"]' && !p.errors.length, JSON.stringify(p));
p = P('https://example.com/x');
ok('a link is words, not a filter', JSON.stringify(p.wire.text) === '["https://example.com/x"]');
p = P('FROM:Bob HAS:Image');
ok('keys any case', JSON.stringify(p.wire.from) === '["Bob"]' && JSON.stringify(p.wire.has) === '["image"]');
p = P('from:');
ok('an unfinished filter stays pending', p.pending && !p.errors.length && !p.wire.from.length);
p = P('has:sticker');
ok('unknown has: is an error', p.errors.length === 1);
p = P('-has:image');
ok('- only with words and from:', p.errors.length === 1);
p = P('during:2026-12-01');
ok('during a day', p.wire.since === sec(new Date(2026, 11, 1)) && p.wire.until === sec(new Date(2026, 11, 2)));
p = P('during:2026-02');
ok('during a month', p.wire.since === sec(new Date(2026, 1, 1)) && p.wire.until === sec(new Date(2026, 2, 1)));
p = P('during:2025');
ok('during a year', p.wire.since === sec(new Date(2025, 0, 1)) && p.wire.until === sec(new Date(2026, 0, 1)));
p = P('after:2026-12-01');
ok('after a day = from the next day', p.wire.since === sec(new Date(2026, 11, 2)) && p.wire.until === null);
p = P('before:2026-12-01');
ok('before a day = up to its start', p.wire.until === sec(new Date(2026, 11, 1)) && p.wire.since === null);
p = P('after:7d');
ok('after:7d = the last 7 days', p.wire.since === sec(new Date(2026, 11, 11, 15, 30)));
p = P('before:2w');
ok('before:2w', p.wire.until === sec(new Date(2026, 11, 4, 15, 30)));
p = P('during:3m');
ok('during:3m = since 3 months ago', p.wire.since === sec(new Date(2026, 8, 18, 15, 30)) && p.wire.until === null);
p = P('during:today');
ok('today', p.wire.since === sec(new Date(2026, 11, 18)) && p.wire.until === sec(new Date(2026, 11, 19)));
p = P('during:yesterday');
ok('yesterday', p.wire.since === sec(new Date(2026, 11, 17)) && p.wire.until === sec(new Date(2026, 11, 18)));
p = P('after:2026-12-05 before:2026-12-01');
ok('dates that leave no time', p.errors.length === 1);
p = P('before:2026-02-30');
ok('impossible date', p.errors.length === 1);
p = P('before:soon');
ok('unknown date word', p.errors.length === 1);
p = P('after:2026-12-01 after:2026-12-10');
ok('two after: = the later', p.wire.since === sec(new Date(2026, 11, 11)));
p = P('-"two words" x');
ok('excluded phrase', JSON.stringify(p.wire.not_text) === '["two words"]' && JSON.stringify(p.wire.text) === '["x"]');
p = P('a - b');
ok('a lone dash is a word', JSON.stringify(p.wire.text) === '["a - b"]');
p = P('"unterminated phrase');
ok('unterminated quote stays pending', p.pending && JSON.stringify(p.wire.text) === '["unterminated phrase"]');
p = P('from:"bob"');
ok('quoted value', JSON.stringify(p.wire.from) === '["bob"]');
p = P(Array.from({ length: 17 }, (_, i) => 'from:n' + i).join(' '));
ok('too many of a kind', p.errors.length >= 1);
// Every chip covers exactly its piece of the query.
const q = 'rust from:bob  "a b" -x';
p = P(q);
ok('token places', JSON.stringify(p.toks.map(t => q.slice(t.start, t.end))) === JSON.stringify(['rust', 'from:bob', '"a b"', '-x']));
// Parsed filters are accepted by the server's rules.
for (const s of ['in:#chat', 'from:bob', 'has:image', 'after:7d', 'domain:github.com', 'mentions:zed', 'ab'])
  ok('accepted: ' + s, core._srchCleanFilter(P(s).wire).ok);
ok('one letter refused', !core._srchCleanFilter(P('a').wire).ok);
ok('only exclusions refused', !core._srchCleanFilter(P('-spam -from:bot').wire).ok);

ok('text preserves whitespace inside a plain phrase', P('  two   words  ').wire.text[0] === 'two   words');
ok('unfinished in: never falls through to this chat', P('private words in:').pending);
ok('inherited object names cannot be has: kinds', P('has:constructor').errors.length === 1);
ok('ill-formed UTF-16 is rejected before framing', !core._srchCleanFilter(P('text\ud800').wire).ok);
ok('relative calendar months clamp to the last day', core._srchDate('1m', +new Date(2026,2,31,15)).start === +new Date(2026,1,28,15));
const ancient = new Date(0); ancient.setFullYear(26,0,1); ancient.setHours(0,0,0,0);
ok('four-digit years below 100 are literal', core._srchDate('0026', now).start === +ancient);

// Exercise panel routing and cancellation in the offline test as well as the browser harness.
const panelStart=app.indexOf('function _srchUnavailable(');
const panelEnd=app.indexOf('function _srchSorted()',panelStart);
const logStart=app.indexOf("    case 'log_lines': {");
const logEnd=app.indexOf('      // Encrypted reactions kept',logStart);
const panel=new Function(`
  const nodes={'search-input':{value:''}, 'search-results':{}, 'search-status':{}, 'search-panel':{classList:{contains:()=>true}}};
  const document={getElementById:id=>nodes[id]};
  const _STATUS_NICK_Q='\u200bstatus', OVERFLOW_Q='*overflow*', _isupport={irc:{casemapping:'ascii'}};
  const networks=[{config:{id:'irc'},channels:[{name:'#public'},{name:'#secret'}]}];
  const queryBufs={irc:new Map([[_STATUS_NICK_Q,_STATUS_NICK_Q]])};
  let active={conn_id:'irc',target:'#public'}, engine=true, locked=false, _vaultNeedsUnlock=false;
  const window={E2E:{_krReceived:true}}, protection=new Set(['#secret','status']);
  const buffers={}, bk=(c,t)=>c+'/'+t.toLowerCase(), getBuf=(c,t)=>buffers[bk(c,t)]||[];
  const _e2eRealTarget=t=>t===_STATUS_NICK_Q?'status':t;
  const _dmTarget=t=>t.toLowerCase()==='status'?_STATUS_NICK_Q:t;
  const _e2eEngineOk=()=>engine, encryptionDeviceLocked=()=>locked;
  const _isE2eConversation=()=>false, _e2eChatHeld=()=>false;
  function e2eTargetState(t,{conn_id}){ return {mode:conn_id==='irc'&&protection.has(t)?'psk':'none'}; }
  const esc=s=>s, _srchRenderChips=()=>{}, _srchRender=()=>{}, _dropClearedLines=()=>{};
  const _isStatusQueryViewLine=m=>m.kind==='privmsg';
  const DM_HISTORY_LOCKED='a', DM_HISTORY_UNAVAILABLE='b', DM_HISTORY_COPY='c',
    PSK_HISTORY_LOCKED='d', PSK_HISTORY_UNAVAILABLE='e', ENCRYPTED_LOCKED_INCOMPLETE='f';
  const frames=[], wsend=f=>{frames.push(f);return true;};
  let _srchTimer=null, decode, chatFallback=0, signal;
  const _decryptLogLines=(_target,_lines,_cid,opts)=>new Promise(r=>{decode=r;signal=opts.searchSignal;});
  ${app.slice(panelStart,panelEnd)}
  function receive(ev){ switch(ev.type){ ${app.slice(logStart,logEnd)} chatFallback++; break; } } }
  return {frames,state:_srch,protection,receive,older:_srchFurtherBack,onPage:_srchOnPage,reset:_srchReset,
    search(q,{scope='chat',target='#public',submit=true}={}){
      _srch.scope=scope; active={conn_id:'irc',target};
      nodes['search-input'].value=q; _srchRun(q,submit);
    },
    setEngine(on){engine=on;}, setDiscovery(on){window.E2E._krReceived=on;},
    longChatList(){networks[0].channels=[{name:'#secret'},...Array.from({length:299},(_,i)=>({name:'#'+'界'.repeat(60)+i}))];},
    lock(){locked=true; _srchReset();}, finish(rows){decode(rows);},
    fellThrough:()=>chatFallback, canceled:()=>signal.aborted, reason:_searchLocalOnly,
  };
`)();

panel.search('typed words', {submit:false});
ok('the application never sends a draft', panel.frames.length===0);
panel.search('typed words');
ok('the application sends a submitted public search', panel.frames.length===1&&panel.frames[0].targets[0].target==='#public');
const pendingReq=panel.frames[0].req;
panel.protection.add('#public');
panel.onPage({req:pendingReq,hits:[],next:[{t:0}]});
ok('a chat becoming encrypted cancels server continuation', panel.frames.length===1&&panel.state.local.length===1);
panel.protection.delete('#public');
// A mixed search: the encrypted chat on this device, only the others on the server.
let sent=panel.frames.length;
panel.search('private words in:#public in:#secret');
ok('a mixed in: search sends only the unencrypted chat', panel.frames.length===sent+1&&JSON.stringify(panel.frames.at(-1).targets.map(t=>t.target))==='["#public"]'
  &&panel.state.local.length===1&&panel.state.local[0].span.target==='#secret');
sent=panel.frames.length;
panel.search('private words', {scope:'all'});
ok('All chats: encrypted chats on this device, the others on the server', panel.frames.length===sent+1&&JSON.stringify(panel.frames.at(-1).targets.map(t=>t.target))==='["#public"]'
  &&panel.state.local.length===2&&!panel.frames.at(-1).targets.some(t=>t.target==='#secret'||t.view==='query'));
sent=panel.frames.length;
panel.search('status words in:status');
ok('the status nick resolves to the private status view', panel.frames.length===sent&&panel.state.local[0]?.span.view==='query');
panel.setEngine(false);
panel.search('console words', {target:'status'});
ok('a missing engine keeps even the console search local', panel.frames.length===sent&&panel.state.local[0]?.span.why==='noengine');
panel.setEngine(true);
panel.setDiscovery(false);
panel.search('unknown words');
ok('an undiscovered encryption state is local', panel.frames.length===sent&&panel.state.local[0]?.span.why==='unknown');
panel.setDiscovery(true);
panel.protection.clear();
panel.longChatList();
panel.search('public search', {scope:'all'});
const wide=panel.frames.at(-1);
const position=wide.targets.map((_,t)=>({t,date:'2026-01-01',id:123456789012345,offsets:[123456789012345],files:'0123456789abcdef'}));
panel.onPage({req:wide.req,hits:[],next:position});
const continued=panel.frames.at(-1);
ok('multibyte frame trimming leaves room for continuation with the same chats',
  wide.targets.length<300&&continued!==wide&&JSON.stringify(wide.targets)===JSON.stringify(continued.targets)&&
  Buffer.byteLength(JSON.stringify(continued))<=65536);
panel.reset();
panel.protection.add('#secret');
panel.search('private words in:#secret');
let work=panel.older();
let older=panel.frames.at(-1);
panel.search('new query', {submit:false});
panel.receive({type:'log_lines',req:older.req,conn_id:'irc',target:'#secret',lines:[]});
await work;
ok('a canceled private reply never falls through to the chat', panel.fellThrough()===0&&panel.state.results.length===0);
panel.search('private words in:#secret');
work=panel.older();
older=panel.frames.at(-1);
panel.receive({type:'log_lines',req:older.req,conn_id:'irc',target:'#secret',lines:[]});
await Promise.resolve();
panel.lock();
panel.finish([{id:1,ts:100,from:'bob',text:'private words',kind:'privmsg'}]);
await work;
ok('a lock during decryption drops the result and query', panel.state.results.length===0&&panel.state.q===''&&panel.state.parsed===null&&panel.canceled());

const decoderStart=app.indexOf('async function _decryptLogLines(');
const decoderEnd=app.indexOf('function stageLogSignalRecovery(',decoderStart);
const noEngineDecode=new Function(`
  const window={}, _e2eEngineOk=()=>false, _srchUnavailable=()=>false;
  const _isDMTarget=()=>true, _isPskHistoryWire=t=>t?.startsWith('sd8~');
  ${app.slice(decoderStart,decoderEnd)}
  return _decryptLogLines;
`)();
const fallbackRows=await noEngineDecode('#secret',[{from:'alice',text:'clear history'},{from:'bob',text:'sd8~wire'}],'irc',
  {searchSignal:new AbortController().signal});
ok('local history with the encryption engine missing can still read a clear row',fallbackRows[0].text==='clear history');

console.log(`search filter checks: ${pass} passed, ${fail} failed`);
process.exit(fail ? 1 : 0);
