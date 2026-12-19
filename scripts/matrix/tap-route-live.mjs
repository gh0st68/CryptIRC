// Matrix (TAP-ROUTE): a tapped notification opens the chat it is for, through the real service
// worker: the push goes through sw.js's push handler, the tap through its notificationclick handler
// (synthetic events in the worker; a synthetic click cannot focus a window, as an iPhone that will
// not focus one), and the page follows whichever copy of the tap reaches it (the worker's message,
// the BroadcastChannel copy or the cache record). alice (a phone-sized browser) has a channel with
// eve and a private chat with mal; real messages from them, then taps:
//  (1) on the private chat, a channel mention is tapped → the channel opens;
//  (2) on the channel, a private message is tapped → the private chat opens;
//  (3)/(4) the same with the page hidden when the tap comes (shown again after it);
//  (5) two taps a second apart (the first one's line is still held in place);
//  (6)-(9) the app was closed: it is opened at the link the posted notification carries (what
//      iOS 18.4+ opens itself: here a navigation of the tab, so this checks the app's startup
//      routing, not iOS's own handling), or plainly (the tap's cache record).
// Each tap: where the page ends up, whether the tapped line is in view, and which copies arrived.
// Uses 3 IRC connections.
import fs from 'node:fs/promises';
import path from 'node:path';
import {main, check, note, waitFor, pause, q, stamp, IRC_PORT, installation, account, device, rawClient} from './lib.mjs';

main('taproute', async () => {
  const A = await installation('a');
  const alice = await account(A, 'tr' + stamp, false, IRC_PORT);
  // (encryption set up: the account's key seals the draft kept for a tap's reload)
  const page = await device(alice, 'alice', {setup: true, mobile: true});
  // An iPhone: touch only, its user agent (the page decides both once, when it loads), so it is
  // loaded again. The page then tells the worker it is a device that takes a notification's link.
  await page.send('Emulation.setUserAgentOverride', {userAgent: 'Mozilla/5.0 (iPhone; CPU iPhone OS 26_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/26.1 Mobile/15E148 Safari/604.1'});
  await page.send('Emulation.setTouchEmulationEnabled', {enabled: true, maxTouchPoints: 5});
  await page.send('Emulation.setEmulatedMedia', {features: [{name: 'pointer', value: 'coarse'}, {name: 'hover', value: 'none'}, {name: 'any-pointer', value: 'coarse'}, {name: 'any-hover', value: 'none'}]});
  await page.send('Page.reload');
  await pause(1500);
  await waitFor(() => page.evaluate("document.readyState==='complete' && typeof networks!=='undefined' && networks.some(n=>n.connected)").catch(() => false), 'page back after reload', 60000);
  note('touch only after reload: ' + await page.evaluate('_touchOnly') + '; vault prompt: ' + await page.evaluate("!!document.querySelector('#custom-prompt-overlay.open')"));
  const chan = '#tr' + stamp;
  const eve = await rawClient('te' + stamp), mal = await rawClient('tm' + stamp);
  eve.send('JOIN ' + chan);
  alice.obs.send({type: 'send', conn_id: alice.id, raw: 'JOIN ' + chan});
  await alice.obs.wait(e => ['irc_join', 'irc_join_ex'].includes(e.type) && e.channel === chan && e.nick === alice.nick, 'alice joins');
  await waitFor(() => page.evaluate(`!!getBuf(${q(alice.id)},${q(chan)})`), 'channel in the page');

  // ── the browser and its service worker over CDP ──
  const cdpPort = Number((await fs.readFile(path.join(page.dir, 'DevToolsActivePort'), 'utf8')).split('\n')[0]);
  const connect = async url => {
    const ws = new WebSocket(url);
    await new Promise((res, rej) => { ws.onopen = res; ws.onerror = rej; });
    let id = 0; const pending = new Map();
    ws.onmessage = e => { const m = JSON.parse(e.data); if (!pending.has(m.id)) return; const p = pending.get(m.id); pending.delete(m.id); m.error ? p.reject(new Error(m.error.message)) : p.resolve(m.result); };
    const send = (method, params = {}) => new Promise((resolve, reject) => { const n = ++id; pending.set(n, {resolve, reject}); ws.send(JSON.stringify({id: n, method, params})); });
    return {ws, send};
  };
  const browser = await connect((await (await fetch(`http://127.0.0.1:${cdpPort}/json/version`)).json()).webSocketDebuggerUrl);
  await browser.send('Browser.grantPermissions', {permissions: ['notifications'], origin: new URL(A.base).origin});
  await waitFor(() => page.evaluate("navigator.serviceWorker.ready.then(r=>!!r.active)"), 'service worker active');
  const swTarget = await waitFor(async () => (await (await fetch(`http://127.0.0.1:${cdpPort}/json`)).json()).find(t => t.type === 'service_worker' && /sw\.js/.test(t.url)), 'service worker target');
  const sw = await connect(swTarget.webSocketDebuggerUrl);
  await sw.send('Runtime.enable');
  const swEval = async expr => {
    const r = await sw.send('Runtime.evaluate', {expression: expr, awaitPromise: true, returnByValue: true});
    if (r.exceptionDetails) throw new Error('sw: ' + (r.exceptionDetails.exception?.description || r.exceptionDetails.text));
    return r.result.value;
  };
  // What the worker posts (its options, `navigate` included), by message id.
  await swEval(`(()=>{ const show=self.registration.showNotification.bind(self.registration); self.__posted=[];
    self.registration.showNotification=(t,o)=>{ self.__posted.push(JSON.parse(JSON.stringify(o||{}))); return show(t,o); }; return true; })()`);
  const postedLink = id => swEval(`(self.__posted.filter(o=>o.data&&o.data.msg_id===${Number(id) || 0}).pop()||{}).navigate||null`);
  await waitFor(() => page.evaluate('_IOS_TAP_LINK===true&&_tapLinkSent==="false"').catch(() => false), 'page reported itself as taking the link');
  // A second tab, to put alice's page in the background.
  const other = await browser.send('Target.createTarget', {url: 'about:blank', background: true});
  const pageTarget = (await (await fetch(`http://127.0.0.1:${cdpPort}/json`)).json()).find(t => t.type === 'page' && t.url.startsWith(A.base));

  // ── a trace of each tap in the page ──
  await page.evaluate(`(()=>{
    window.__trace=[]; const T=(k,v)=>window.__trace.push([Date.now()%100000,k,v]);
    navigator.serviceWorker.addEventListener('message',e=>{ if(e.data?.type==='notification_click') T('sw-message',e.data.target); });
    try{ const bc=new BroadcastChannel('cryptirc-notif'); bc.onmessage=e=>T('bc',e.data?.target+' hidden='+document.hidden+' focus='+document.hasFocus()); }catch(_){}
    const wrap=(name)=>{ const f=window[name]; window[name]=function(...a){ T(name,String(a[1])); return f.apply(this,a); }; };
    wrap('jumpToMessage'); wrap('setActive'); wrap('_drainPendingNotifNav');
    document.addEventListener('visibilitychange',()=>T('visibility',document.visibilityState));
  })()`);

  const where = (target, id) => page.evaluate(`(()=>{
    const area=document.getElementById('chat-area'), row=area.querySelector('.msg-row[data-msg-id="${Number(id) || 0}"]');
    const a=area.getBoundingClientRect(), b=row?.getBoundingClientRect();
    return {active:active?.target, open:isActive(${q(alice.id)},${q(target)}), inView:!!b&&b.top>=a.top-2&&b.bottom<=a.bottom+2,
      waiting:!!_tapWaiting, hidden:document.hidden, trace:window.__trace.splice(0)};
  })()`);
  const nick = () => page.evaluate(`(networks.find(n=>n.config.id===${q(alice.id)})||{}).nick||${q(alice.nick)}`);
  // A real message; resolves with its id and time as alice's server stored it.
  const message = async (who, to, text) => {
    who.send(`PRIVMSG ${to} :${text}`);
    const ev = await alice.obs.wait(e => e.type === 'irc_message' && String(e.text).includes(text), 'message on the server: ' + text);
    return {id: ev.msg_id, ts: ev.ts, from: ev.from};
  };
  // The push sw.js gets for it (as notifications.rs builds it), then a tap on that notification.
  const pushAndTap = (target, m, isDm) => swEval(`(async()=>{
    const data={title:'CryptIRC test',body:'<${m.from}> test',conn_id:${q(alice.id)},target:${q(target)},from:${q(m.from)},ts:${Number(m.ts)},is_dm:${!!isDm},encrypted:false,locked:false,msg_id:${Number(m.id) || 0}};
    self.dispatchEvent(new PushEvent('push',{data:JSON.stringify(data)}));
    let n=null; for(let i=0;i<40&&!n;i++){ await new Promise(r=>setTimeout(r,100)); n=(await self.registration.getNotifications()).find(x=>x.data&&x.data.msg_id===${Number(m.id) || 0}); }
    if(!n) return 'no notification shown';
    self.dispatchEvent(new NotificationEvent('notificationclick',{notification:n}));
    return 'tapped';
  })()`);
  const pushOnly = (target, m, isDm) => swEval(`(async()=>{
    const data={title:'CryptIRC test',body:'<${m.from}> test',conn_id:${q(alice.id)},target:${q(target)},from:${q(m.from)},ts:${Number(m.ts)},is_dm:${!!isDm},encrypted:false,locked:false,msg_id:${Number(m.id) || 0}};
    self.dispatchEvent(new PushEvent('push',{data:JSON.stringify(data)}));
    for(let i=0;i<40;i++){ await new Promise(r=>setTimeout(r,100)); if(self.__posted.some(o=>o.data&&o.data.msg_id===${Number(m.id) || 0})) return true; }
    return false;
  })()`);
  const filler = async (who, to, n, tag) => { for (let i = 0; i < n; i++) { who.send(`PRIVMSG ${to} :${tag} filler ${i}`); await pause(150); } };

  // Some history in both chats.
  await filler(eve, chan, 25, 'chan');
  await filler(mal, alice.nick, 6, 'pm');
  await waitFor(() => page.evaluate(`getBuf(${q(alice.id)},${q(mal.nick || ('tm' + stamp))})?.length>0`).catch(() => false), 'private chat in the page').catch(() => {});
  const pm = 'tm' + stamp;

  const scenario = async (label, {from: startOn, to, who, isDm, mode}) => {
    await page.evaluate(`setActive(${q(alice.id)},${q(startOn)})`); await pause(600);
    const text = (isDm ? '' : (await nick()) + ': ') + label + ' ' + stamp;
    const m = await message(who, isDm ? alice.nick : chan, text);
    await filler(who, isDm ? alice.nick : chan, 25, label);   // (the line well off the screen: the tap must bring it)
    await pause(400);
    if (mode === 'hidden') {
      await browser.send('Target.activateTarget', {targetId: other.targetId}); await pause(500);
      check(`${label}: the app is really in the background when the tap comes`, await page.evaluate('document.visibilityState') === 'hidden');
    }
    if (mode === 'frozen') { await page.send('Page.setWebLifecycleState', {state: 'frozen'}); await pause(300); }
    const tapped = await pushAndTap(to, m, isDm);
    if (mode === 'frozen') { await pause(800); await page.send('Page.setWebLifecycleState', {state: 'active'}); }
    if (mode === 'hidden' || mode === 'frozen') { await pause(600); await browser.send('Target.activateTarget', {targetId: pageTarget.id}); await page.send('Page.bringToFront'); }
    await pause(5500);
    const w = await where(to, m.id);
    note(`${label}: ${tapped}; on ${w.active} (hidden=${w.hidden}); line in view ${w.inView}; trace ${JSON.stringify(w.trace)}`);
    check(`${label}: the tap opens ${isDm ? 'the private chat' : 'the channel'}`, w.open);
    check(`${label}: the tapped line is in view`, w.inView);
    return w;
  };

  const only = process.env.ONLY || '';
  if (!only) {
  await scenario('pm-to-channel', {from: pm, to: chan, who: eve, isDm: false});
  await scenario('channel-to-pm', {from: chan, to: pm, who: mal, isDm: true});
  const vis = await page.evaluate('document.visibilityState');
  await browser.send('Target.activateTarget', {targetId: other.targetId}); await pause(500);
  const hiddenWorks = await page.evaluate('document.visibilityState');
  await browser.send('Target.activateTarget', {targetId: pageTarget.id}); await pause(500);
  note(`page visibility: ${vis}; with the other tab in front: ${hiddenWorks}`);
  await scenario('hidden-pm-to-channel', {from: pm, to: chan, who: eve, isDm: false, mode: 'hidden'});
  await scenario('hidden-channel-to-pm', {from: chan, to: pm, who: mal, isDm: true, mode: 'hidden'});
  // (No frozen-page case: headless Chromium leaves a page hidden after Page.setWebLifecycleState
  // frozen → active even when it is brought to the front, so it would test the harness.)

  // (7) two taps a second apart: a PM, then a channel mention while the PM's line is held.
  await page.send('Page.bringToFront'); await pause(300);
  await page.evaluate(`setActive(${q(alice.id)},${q(pm)})`); await pause(600);
  const m1 = await message(mal, alice.nick, 'double one ' + stamp);
  const m2 = await message(eve, chan, (await nick()) + ': double two ' + stamp);
  await pause(400);
  const t1 = await pushAndTap(pm, m1, true); await pause(1000);
  const t2 = await pushAndTap(chan, m2, false); await pause(5500);
  const w = await where(chan, m2.id);
  note(`double: ${t1}/${t2}; on ${w.active}; trace ${JSON.stringify(w.trace)}`);
  check('two taps a second apart: the second one wins (the channel opens)', w.open);
  check('two taps a second apart: its line is in view', w.inView);
  check('no page errors', page.errors.length === 0);
  if (page.errors.length) note('page errors: ' + page.errors.slice(0, 5).join(' | '));
  }
  // (From the first moment of a page: the tap functions, the pending tap, the tap records.)
  await page.send('Page.addScriptToEvaluateOnNewDocument', {source: `(()=>{
    window.__trace=[]; const T=(k,v)=>window.__trace.push([Date.now()%100000,k,v]);
    const iv=setInterval(()=>{ if(typeof jumpToMessage!=='function'||typeof _drainPendingNotifNav!=='function') return; clearInterval(iv);
      const wrap=n=>{const f=window[n];window[n]=function(...a){ T(n,String(a[1])+(n==='_drainPendingNotifNav'?' pending='+JSON.stringify(_pendingNotifNav&&{t:_pendingNotifNav.target,live:_pendingNotifNav.live,no:_pendingNotifNav._tapNo,serial:_liveTapSerial}):'')); return f.apply(this,a);};};
      ['jumpToMessage','setActive','_drainPendingNotifNav','_readNotifClickCacheOnce','_afterCoverGone','_vaultAutoLockFire'].forEach(wrap);
      T('hooked','networks='+(typeof networks!=='undefined'&&networks?networks.length:'-'));
    },5);
  })()`});

  // (8)/(9) the app was closed (an iPhone ends a home-screen app in the background): the tap opens
  // it again — at the tap's link (the worker's openWindow), or plainly (the tap's cache record).
  const cold = async (label, {to, who, isDm, viaLink, staleFor = null}) => {
    await page.evaluate(`setActive(${q(alice.id)},${q(to === chan ? pm : chan)})`); await pause(800);
    const text = (isDm ? '' : (await nick()) + ': ') + label + ' ' + stamp;
    const m = await message(who, isDm ? alice.nick : chan, text);
    await filler(who, isDm ? alice.nick : chan, 25, label);   // (the line well off the screen: the tap must bring it)
    await pause(600);
    // The page goes away (its last chat is the other one).
    await page.send('Page.navigate', {url: 'about:blank'}); await pause(800);
    await swEval("caches.delete('cryptirc-notif-intent').then(()=>true)");
    let tapped, link = null;
    if (viaLink) {
      // iOS 18.4+ opens the notification's own link itself: no click, no tap record. The link is
      // the one the worker builds for that notification (sw.js tapUrl).
      if (staleFor) await pushAndTap(staleFor.to, staleFor.m, staleFor.isDm);   // (an older alert's tap that did not get through)
      await pushOnly(to, m, isDm);
      link = await postedLink(m.id);
      check(`${label}: the notification the worker posted carries its link`, !!link && new URL(link).searchParams.get('target') === to && new URL(link).searchParams.get('mid') === String(m.id));
      const records = await swEval("caches.open('cryptirc-notif-intent').then(c=>c.keys()).then(k=>k.length)");
      tapped = 'opened its link; records: ' + records;
      if (staleFor) check(`${label}: the older tap is waiting in the cache`, records === 1);
      else check(`${label}: opened by its link alone (no tap record to fall back on)`, records === 0);
    } else tapped = await pushAndTap(to, m, isDm);
    await page.send('Page.navigate', {url: viaLink ? link : A.base + '/'});
    await waitFor(() => page.evaluate("document.readyState==='complete' && typeof networks!=='undefined' && networks.some(n=>n.connected)").catch(() => false), label + ': app back', 60000);
    note(label + ' records: ' + await swEval("caches.open('cryptirc-notif-intent').then(c=>c.keys()).then(k=>k.map(r=>new URL(r.url).pathname).join(','))"));
    await pause(7000);
    const w = await where(to, m.id);
    note(`${label}: ${tapped}; on ${w.active}; line in view ${w.inView}; trace ${JSON.stringify(w.trace)}`);
    check(`${label}: the tap opens ${isDm ? 'the private chat' : 'the channel'}`, w.open);
    check(`${label}: the tapped line is in view`, w.inView);
  };
  await cold('cold-link-channel', {to: chan, who: eve, isDm: false, viaLink: true});
  await cold('cold-link-pm', {to: pm, who: mal, isDm: true, viaLink: true});
  // (10) an older alert for the other chat was tapped first and did not get through (its tap record
  // is waiting): the newer tap's link still wins.
  const staleM = await message(mal, alice.nick, 'stale tap ' + stamp);
  await cold('cold-link-after-stale', {to: chan, who: eve, isDm: false, viaLink: true, staleFor: {to: pm, m: staleM, isDm: true}});
  await cold('cold-plain-channel', {to: chan, who: eve, isDm: false, viaLink: false});
  // (11) a draft in the private chat, then a channel mention's link opens the app again (a reload):
  // the draft is back in the private chat.
  {
    await page.evaluate(`setActive(${q(alice.id)},${q(pm)})`); await pause(800);
    await page.evaluate(`(()=>{ const i=document.getElementById('msg-input'); i.value='keep me ${stamp}'; i.dispatchEvent(new Event('input',{bubbles:true})); })()`);
    const sealable = await page.evaluate('!!_sealKey()');
    note('account key here to seal the draft: ' + sealable);
    if (!sealable) {
      // (Without the key the draft is not stored: the link is held off and the box keeps it.)
      await waitFor(() => page.evaluate(`_tapLinkSent==='true'`).catch(() => false), 'hold reported (draft cannot be kept)');
      const m0 = await message(eve, chan, (await nick()) + ': no key case ' + stamp);
      await pushOnly(chan, m0, false);
      check('without the key to seal it, a draft holds the link off', !(await postedLink(m0.id)));
      check('…and the draft is never stored in clear', await page.evaluate("!sessionStorage.getItem('cryptirc_reload_draft')"));
    }
    await waitFor(() => page.evaluate(`(()=>{ const r=JSON.parse(sessionStorage.getItem('cryptirc_reload_draft')||'null'); return !!r&&typeof r.s==='string'&&!('v' in r)&&_tapLinkSent==='false'; })()`).catch(() => false), 'draft kept (sealed) for a reload');
    const m = await message(eve, chan, (await nick()) + ': draft case ' + stamp);
    await filler(eve, chan, 25, 'draft case');
    await pushOnly(chan, m, false);
    const link = await postedLink(m.id);
    check('with a draft kept, the notification still carries its link', !!link);
    await page.send('Page.navigate', {url: link || A.base + '/'});
    await waitFor(() => page.evaluate("document.readyState==='complete' && typeof networks!=='undefined' && networks.some(n=>n.connected)").catch(() => false), 'app back (draft case)', 60000);
    await pause(5000);
    const opened = await where(chan, m.id);
    check('the link opens the channel at its line', opened.open && opened.inView);
    await page.evaluate(`setActive(${q(alice.id)},${q(pm)})`); await pause(800);
    const back = await page.evaluate("document.getElementById('msg-input').value");
    check('the draft is back in the private chat after the reload', back === 'keep me ' + stamp);
    note('draft after reload: ' + JSON.stringify(back));
    await page.evaluate("(()=>{ const i=document.getElementById('msg-input'); i.value=''; i.dispatchEvent(new Event('input',{bubbles:true})); })()");
    await waitFor(() => page.evaluate("!sessionStorage.getItem('cryptirc_reload_draft')").catch(() => false), 'draft cleared');
  }
  await cold('cold-plain-pm', {to: pm, who: mal, isDm: true, viaLink: false});
  // (12, last: the device may stay locked) auto-lock on and its limit long past when a link opens the app: the lock check runs from
  // the server's first state, before the tapped chat is followed.
  {
    await page.evaluate("localStorage.setItem('cryptirc_vault_autolock','5');localStorage.setItem('cryptirc_vault_activity_ts',String(Date.now()-30*60000))");
    const m = await message(eve, chan, (await nick()) + ': autolock case ' + stamp);
    await pushOnly(chan, m, false);
    const link = await postedLink(m.id);
    await page.send('Page.navigate', {url: link || A.base + '/'});
    await waitFor(() => page.evaluate("document.readyState==='complete' && typeof networks!=='undefined' && networks.some(n=>n.connected)").catch(() => false), 'app back (auto-lock case)', 60000);
    await pause(4000);
    const tr = await page.evaluate('window.__trace.map(t=>t[1])');
    const fire = tr.indexOf('_vaultAutoLockFire'), jump = tr.indexOf('jumpToMessage');
    note('auto-lock case trace: ' + JSON.stringify(tr.slice(0, 12)));
    check('auto-lock past its limit: the lock check runs before the tapped chat is followed', fire >= 0 && (jump < 0 || fire < jump));
    await page.evaluate("localStorage.removeItem('cryptirc_vault_autolock');localStorage.removeItem('cryptirc_vault_activity_ts')");
  }

});
