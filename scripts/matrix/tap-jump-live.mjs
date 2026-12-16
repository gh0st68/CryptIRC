// Matrix (TAP): a tap on a notification opens its chat, scrolls to that exact message and
// highlights it, as a click in Notices does — also when the app wakes up from the background:
// on a phone its connection was closed, the message and newer lines arrive with the catch-up
// after the tap. alice (a phone-sized browser) is mentioned by eve in a channel while her app is
// "asleep" (network off), then more lines follow from two other ordinary clients; the tap comes
// as the service worker delivers it (its message to the page). Also: a tap for a message that is
// already loaded, with newer lines below it, and a tap while another chat is open; the page is
// still hidden when the tap arrives and shows 7 s later (the highlight must be seen then).
// Uses 4 IRC connections.
import {main, check, note, waitFor, settles, pause, q, stamp, IRC_PORT, installation, account, device, rawClient} from './lib.mjs';

main('tapjump', async () => {
  const A = await installation('a');
  const alice = await account(A, 'ta' + stamp, false, IRC_PORT);
  const page = await device(alice, 'alice', {setup: false, mobile: true});
  const chan = '#tap' + stamp;
  const eve = await rawClient('te' + stamp), mal = await rawClient('tm' + stamp), sam = await rawClient('ts' + stamp);
  for (const c of [eve, mal, sam]) c.send('JOIN ' + chan);
  alice.obs.send({type: 'send', conn_id: alice.id, raw: 'JOIN ' + chan});
  await alice.obs.wait(e => ['irc_join', 'irc_join_ex'].includes(e.type) && e.channel === chan && e.nick === alice.nick, 'alice joins');
  await waitFor(() => page.evaluate(`!!getBuf(${q(alice.id)},${q(chan)})`), 'channel in the page');
  const nickOf = () => page.evaluate(`(networks.find(n=>n.config.id===${q(alice.id)})||{}).nick||${q(alice.nick)}`);
  const filler = async (n, tag) => {
    for (let i = 0; i < n; i++) { (i % 2 ? mal : sam).send(`PRIVMSG ${chan} :${tag} filler line ${i}`); await pause(120); }
  };
  // Where the message stands in the open chat: shown, in view, highlighted, chat not at its bottom.
  const where = (id, text) => page.evaluate(`(()=>{
    const area=document.getElementById('chat-area');
    const rows=[...area.querySelectorAll('.msg-row')];
    const row=rows.find(r=>Number(r.dataset.msgId)===${Number(id) || 0})||rows.find(r=>(r.textContent||'').includes(${q(text)}));
    const open=isActive(${q(alice.id)},${q(chan)});
    if(!row) return {open,row:false};
    const a=area.getBoundingClientRect(), b=row.getBoundingClientRect();
    return {open,row:true,inView:b.top>=a.top-2&&b.bottom<=a.bottom+2,flash:row.classList.contains('flash'),
      atBottom:area.scrollHeight-area.scrollTop-area.clientHeight<10};
  })()`);
  const tap = (ts, id, from) => page.evaluate(`navigator.serviceWorker.dispatchEvent(new MessageEvent('message',{data:{
    type:'notification_click',conn_id:${q(alice.id)},target:${q(chan)},ts:${ts},from:${q(from)},msg_id:${id},t:${Date.now()}}}))`);
  // Follow the page for `ms`: did the message show in view and highlighted, and where does it end?
  const follow = async (id, text, ms) => {
    let seen = false, last = null;
    const until = Date.now() + ms;
    while (Date.now() < until) {
      last = await where(id, text).catch(() => null);
      if (last?.open && last.row && last.inView && last.flash) seen = true;
      await pause(100);
    }
    return {seen, last};
  };
  const mention = async label => {
    const text = `${await nickOf()}: ${label} look at this ${stamp}`;
    eve.send(`PRIVMSG ${chan} :${text}`);
    const ev = await alice.obs.wait(e => e.type === 'irc_message' && String(e.text).includes(label + ' look at this'), label + ' mention on the server');
    return {text, id: ev.msg_id, ts: ev.ts};
  };

  // 1. Already loaded, 30 newer lines below it, another chat open: the tap scrolls up to it.
  const m1 = await mention('loaded');
  await filler(30, 'one');
  await waitFor(() => page.evaluate(`getBuf(${q(alice.id)},${q(chan)}).some(m=>/one filler line 29/.test(m.text))`), 'lines shown');
  await page.evaluate(`setActive(${q(alice.id)},'status')`);
  await pause(400);
  await tap(m1.ts, m1.id, eve.nick);
  const r1 = await follow(m1.id, 'loaded look at this', 2500);
  check('a tap opens the chat, scrolls up to the tapped message and highlights it', r1.seen);
  check('  … and the chat stays on it (not pulled to the bottom)', !!r1.last?.inView && !r1.last.atBottom);

  // 2. The app was asleep: its connection is closed (iOS closes it in the background), the
  // mention and 30 newer lines arrive meanwhile, then the tap wakes it.
  await page.evaluate(`setActive(${q(alice.id)},'status')`);
  await pause(300);
  await page.send('Network.emulateNetworkConditions', {offline: true, latency: 0, downloadThroughput: -1, uploadThroughput: -1});
  await page.evaluate('try{ws&&ws.close()}catch(_){}');
  await waitFor(() => page.evaluate('!(ws&&ws.readyState===1)'), 'page offline');
  const m2 = await mention('asleep');
  await filler(30, 'two');
  await pause(800);
  check('the page did not get the lines while asleep', !(await page.evaluate(`getBuf(${q(alice.id)},${q(chan)}).some(m=>/asleep look at this/.test(m.text))`)));
  // The tap reaches the page before it is on screen (an iPhone brings the app to the front
  // after the service worker has delivered the tap): hidden for 7 s, then shown.
  await page.evaluate("Object.defineProperty(document,'hidden',{configurable:true,get:()=>true})");
  await page.send('Network.emulateNetworkConditions', {offline: false, latency: 0, downloadThroughput: -1, uploadThroughput: -1});
  await tap(m2.ts, m2.id, eve.nick);
  await pause(7000);
  await page.evaluate("delete document.hidden;document.dispatchEvent(new Event('visibilitychange'))");
  const r2 = await follow(m2.id, 'asleep look at this', 8000);
  note('after waking: ' + q(r2.last));
  check('after waking up: the tap opens the chat, scrolls up to the message once it arrives and highlights it', r2.seen);
  check('  … and the chat stays on it after the catch-up (not pulled to the bottom)', !!r2.last?.inView && !r2.last.atBottom);
  check('no page errors', !(await page.evaluate('(window.__errors||[]).length').catch(() => 0)));
});
