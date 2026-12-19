// Matrix (SEARCH): the search panel against the real server and an IRC network. alice (a
// browser) is in two channels with ordinary IRC clients eve and mal, and has an encrypted
// (Signal) private chat with bob (a second installation). Searches are typed into the panel:
//  (1) words, phrases, -word, from:, -from:, mentions:, has:link/image/video, domain:, dates;
//  (2) All chats and in:, with each result naming its chat; a result opens its chat;
//  (3) paging: more matches than a page, Load older, no line twice, Oldest first;
//  (4) Links (each address once) and Media;
//  (5) the encrypted chat: searched on the device only (no search request, nothing of the words
//      sent), and Search further back opens older history on the device and finds what was not
//      loaded;
//  (6) the server: another account's network is refused, and its log holds only ciphertext for
//      the encrypted chat (a direct search for its words finds nothing).
// Uses 4 IRC connections.
import {main, check, note, waitFor, pause, q, stamp, IRC_PORT, installation, account, request, observer, password, vault, device, compose, rawClient, encryptedPair, hasMsg} from './lib.mjs';

main('search', async () => {
  const A = await installation('a'), B = await installation('b');
  const alice = await account(A, 'sa' + stamp, true, IRC_PORT);
  const bob = await account(B, 'sb' + stamp, true, IRC_PORT);
  const page = await device(alice, 'alice', {setup: true});
  await device(bob, 'bob', {setup: true});
  const chan = '#se' + stamp, chan2 = '#sf' + stamp;
  const eve = await rawClient('se' + stamp), mal = await rawClient('sm' + stamp);
  for (const c of [chan, chan2]) {
    alice.obs.send({type: 'send', conn_id: alice.id, raw: 'JOIN ' + c});
    await alice.obs.wait(e => ['irc_join', 'irc_join_ex'].includes(e.type) && e.channel === c && e.nick === alice.nick, 'alice joins ' + c);
  }
  eve.send('JOIN ' + chan); eve.send('JOIN ' + chan2); mal.send('JOIN ' + chan);
  await waitFor(() => page.evaluate(`(networks.find(n=>n.config.id===${q(alice.id)}).channels.find(c=>c.name===${q(chan)})?.names||[]).some(n=>n.endsWith(${q(mal.nick || 'sm' + stamp)}))`).catch(() => false), 'eve and mal in the channel', 30000);
  const eveN = 'se' + stamp, malN = 'sm' + stamp;
  const say = async (client, target, text) => { client.send(`PRIVMSG ${target} :${text}`); await pause(1100); };
  // ── traffic ──
  await say(eve, chan, `hello rust compiler is slow ${stamp}`);
  await say(eve, chan, 'look https://github.com/gh0st68/CryptIRC');
  await say(eve, chan, 'pic https://img.example.org/cat.png');
  await say(mal, chan, 'rust from mal https://gitlab.com/x/y');
  await say(eve, chan, 'again https://github.com/gh0st68/CryptIRC');
  await say(eve, chan, `${alice.nick}: ping about the release`);
  await say(eve, chan, 'video https://youtu.be/abc123');
  await say(eve, chan, 'rust wip notes');
  await say(eve, chan2, `elsewhere rust ${stamp}`);
  const BULK = 64;
  for (let i = 0; i < BULK; i++) await say(i % 2 ? mal : eve, chan, `bulk ${String(i).padStart(2, '0')} needle${stamp}`);
  await waitFor(() => page.evaluate(`getBuf(${q(alice.id)},${q(chan)}).some(m=>m.text==='bulk ${String(BULK - 1).padStart(2, '0')} needle${stamp}')`), 'every line arrived', 60000);
  note('traffic sent');

  // Every frame the page sends, to prove what never left it.
  await page.evaluate(`(()=>{ window.__frames=[]; const w=wsend; wsend=f=>{ try{ window.__frames.push(JSON.stringify(f)); }catch(_){} return w(f); }; })()`);
  const search = (query, {scope = 'chat', order = 'new', tab = 'messages', chat = chan} = {}) => page.evaluate(`(async()=>{
    const sleep=ms=>new Promise(r=>setTimeout(r,ms));
    setActive(${q(alice.id)},${q(chat)}); await sleep(50);
    const p=document.getElementById('search-panel');
    if(!p.classList.contains('show')) toggleSearchPanel();
    if(_srch.scope!==${q(scope)}) document.querySelector('#search-opts [data-scope=${q(scope)}]').click();
    if(_srch.oldest!==(${q(order)}==='old')) document.querySelector('#search-opts [data-order=${q(order)}]').click();
    document.querySelector('#search-tabs [data-tab=${q(tab)}]').click();
    const inp=document.getElementById('search-input');
    inp.value=${q(query)}; inp.dispatchEvent(new Event('input'));
    document.getElementById('search-submit').click();
    await sleep(400);
    for(let i=0;i<150;i++){ if(!_srch.busy&&!_srch.localBusy) break; await sleep(100); }
    const res=document.getElementById('search-results');
    return {texts:_srchSorted().map(r=>r.m.text), chats:_srchSorted().map(r=>r.target), more:_srch.more, error:_srch.error,
      local:_srch.local.length, shown:res.querySelectorAll('.search-result').length, text:res.textContent,
      links:[...res.querySelectorAll('.search-link-url')].map(a=>a.textContent), tiles:res.querySelectorAll('.search-tile').length};
  })()`);
  const more = () => page.evaluate(`(async()=>{ const sleep=ms=>new Promise(r=>setTimeout(r,ms));
    const b=[...document.querySelectorAll('#search-results .search-more')].find(x=>/Load (older|newer)/.test(x.textContent)); if(!b) return false;
    b.click(); await sleep(300); for(let i=0;i<150;i++){ if(!_srch.busy) break; await sleep(100); } return true; })()`);

  // (1) filters
  let r = await search('rust compiler');
  check('a phrase finds exactly its line', r.texts.length === 1 && r.texts[0].startsWith('hello rust compiler'));
  r = await search(`from:${eveN} has:link`);
  check('from: + has:link: the links eve shared', r.texts.length === 4 && r.texts.every(t => /https:/.test(t)));
  r = await search('has:image');
  check('has:image: the picture', r.texts.length === 1 && r.texts[0].includes('cat.png'));
  r = await search('has:video');
  check('has:video: the YouTube link', r.texts.length === 1 && r.texts[0].includes('youtu.be'));
  r = await search('domain:github.com');
  check('domain:', r.texts.length === 2);
  r = await search('mentions:' + alice.nick);
  const nickNow = await page.evaluate(`(networks.find(n=>n.config.id===${q(alice.id)})||{}).nick||null`);
  if (!(r.texts.length === 1 && r.texts[0].includes('ping about the release'))) note('mentions: ' + JSON.stringify({nick: alice.nick, nickNow, texts: r.texts, error: r.error, text: r.text.slice(0, 300)}));
  check('mentions:', r.texts.length === 1 && r.texts[0].includes('ping about the release'));
  r = await search(`rust -from:${malN} -wip`);
  check('-from: and -word leave lines out', r.texts.length === 1 && r.texts[0].startsWith('hello rust'));
  r = await search('rust during:today');
  check('during:today', r.texts.length === 3);
  r = await search('rust before:today');
  check('before:today finds nothing (all of it is from today)', r.texts.length === 0 && /No results/.test(r.text));
  r = await search('before:soon');
  check('a bad date is explained, nothing is searched', /needs a date/.test(r.text));

  // (2) All chats, in:, opening a result
  r = await search('rust', {scope: 'all'});
  check('All chats: both channels, each result names its chat', r.texts.length === 4 && r.chats.includes(chan2) && r.text.includes(chan2));
  r = await search('rust in:' + chan2, {scope: 'all'});
  check('in: narrows to one chat', r.texts.length === 1 && r.chats[0] === chan2);
  const opened = await page.evaluate(`(async()=>{ document.querySelector('#search-results .search-result').click();
    await new Promise(r=>setTimeout(r,800)); return {chat:active.target, panel:document.getElementById('search-panel').classList.contains('show'),
    row:[...document.querySelectorAll('#chat-area .msg-body')].some(e=>e.textContent.includes('elsewhere rust'))}; })()`);
  check('a result opens its chat at the line', opened.chat === chan2 && !opened.panel && opened.row);

  // (3) paging
  r = await search('needle' + stamp);
  const first = r.texts.length;
  check('a full page, with more to load', first >= 40 && first < BULK && r.more, `${first} more=${r.more}`);
  for (let page = 0; page < 8 && await more(); page++) { /* until the end */ }
  r = await page.evaluate(`({texts:_srchSorted().map(r=>r.m.text),more:_srch.more,text:document.getElementById('search-results').textContent})`);
  check('Load older reaches the end: every line once, newest first', r.texts.length === BULK && new Set(r.texts).size === BULK && !r.more
    && r.texts[0].startsWith('bulk ' + (BULK - 1)) && /across all history/.test(r.text));
  r = await search('needle' + stamp, {order: 'old'});
  for (let page = 0; page < 8 && await more(); page++) { /* until the end */ }
  r = await page.evaluate(`({texts:_srchSorted().map(r=>r.m.text)})`);
  check('Oldest first', r.texts.length === BULK && r.texts[0].startsWith('bulk 00'));

  // (4) Links / Media
  r = await search('has:link', {tab: 'links'});
  check('Links: each address once', r.links.filter(l => l.includes('github.com/gh0st68')).length === 1 && /shared 2 times/.test(r.text) && r.links.length === 4);
  r = await search('has:image has:video', {tab: 'media'});
  check('Media: the picture and the video', r.tiles === 2);
  await page.evaluate(`document.querySelector('#search-tabs [data-tab="messages"]').click()`);

  // (5) the encrypted chat
  await encryptedPair(bob, alice);
  const secret = 'zebra' + stamp;
  for (let i = 0; i < 3; i++) await compose(bob.page, bob.id, alice.nick, `${secret} old ${i}`);
  await waitFor(() => hasMsg(alice, bob.nick, `${secret} old 2`, {encrypted: true}), 'alice decrypts', 90000);
  await compose(bob.page, bob.id, alice.nick, `${secret} recent`);
  await waitFor(() => hasMsg(alice, bob.nick, `${secret} recent`, {encrypted: true}), 'alice decrypts the last one', 90000);
  // Only the newest line stays loaded (as when older history was never opened on this device).
  await page.evaluate(`(()=>{ const b=getBuf(${q(alice.id)},${q(bob.nick)}); const keep=b.filter(m=>String(m.text).includes(${q(secret + ' recent')})); b.length=0; b.push(...keep); })()`);
  await page.evaluate('window.__frames.length=0');
  r = await search(secret, {chat: bob.nick});
  check('encrypted chat: searched on this device (the loaded line)', r.local === 1 && r.texts.length === 1 && /on this device only/i.test(r.text));
  await page.evaluate(`(async()=>{ const b=[...document.querySelectorAll('#search-results .search-more')].find(x=>/further back/.test(x.textContent)); b&&b.click(); })()`);
  await waitFor(() => page.evaluate('!_srch.localBusy&&_srch.local.every(L=>L.done)'), 'further back done', 60000);
  r = await page.evaluate(`({texts:_srchSorted().map(r=>r.m.text), inChat:getBuf(${q(alice.id)},${q(bob.nick)}).length})`);
  check('Search further back opens older history on the device and finds it (not added to the chat)', r.texts.filter(t => t.startsWith(secret)).length === 4 && r.inChat === 1);
  const frames = await page.evaluate('window.__frames');
  check('private history uses a positional request with no filter', frames.some(f=>{ const m=JSON.parse(f); return m.type==='get_logs'&&Array.isArray(m.search_cursor)&&!m.filter; }));
  await page.evaluate('window.__frames.length=0');
  r = await search(secret, {chat: bob.nick, scope: 'all'});
  const mixedFrames = (await page.evaluate('window.__frames')).map(f => JSON.parse(f)).filter(f => f.type === 'search_history');
  check('mixed All chats: the encrypted chat is searched on this device, only the other chats are sent', r.local === 1 && r.texts.includes(secret + ' recent')
    && mixedFrames.length >= 1 && mixedFrames.every(f => !f.targets.some(t => t.target.toLowerCase() === bob.nick.toLowerCase())));

  check('nothing of the words left the page; only history pages were asked for', !frames.some(f => f.includes(secret)) && frames.some(f => /"get_logs"/.test(f)) && !frames.some(f => /search_history|search_logs/.test(f)));

  // (6) the server
  // Another account on the same installation, with a network of its own.
  const foreign = await account(A, 'sx' + stamp, true, IRC_PORT);
  const foreignId = foreign.id;
  alice.obs.send({type: 'search_history', req: 'foreign1', targets: [{conn_id: foreignId, target: chan}], filter: {text: ['rust']}});
  const refused = await alice.obs.wait(e => e.type === 'search_page' && e.req === 'foreign1', 'foreign search answered');
  check("another account's network is refused", !!refused.error && !(refused.hits || []).length);
  alice.obs.send({type: 'search_history', req: 'cipher1', targets: [{conn_id: alice.id, target: bob.nick}], filter: {text: [secret]}});
  const cipher = await alice.obs.wait(e => e.type === 'search_page' && e.req === 'cipher1', 'direct search answered');
  check('the server cannot find the encrypted words (it only has ciphertext)', !cipher.error && !(cipher.hits || []).length && !cipher.next);
  alice.obs.send({type: 'search_history', req: 'bad1', targets: [{conn_id: alice.id, target: chan}], filter: {text: ['a']}});
  const bad = await alice.obs.wait(e => e.type === 'search_page' && e.req === 'bad1', 'short search answered');
  check('a one-letter search is refused by the server too', !!bad.error);
  const errs = page.errors.length;
  check('page has no runtime errors', errs === 0);
});
