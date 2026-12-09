// Matrix (PM-RESUME): a phone app that was in the background (page suspended, its socket
// dead) is brought back: a private chat someone STARTED while it was away must show up in the
// chat list without closing and reopening the app. Before 0.5.49's fix the page asked the
// server for new private chats only once per page load, so the second time (and every time
// after the first) the new chat stayed missing until a full restart.
// Three rounds, each with a fresh plain IRC user who has never written before. Uses 3 IRC connections.
import {main, check, note, waitFor, settles, pause, q, stamp, installation, account, device, rawClient, noPageErrors} from './lib.mjs';

main('pm-resume', async () => {
  const A = await installation('a');
  const alice = await account(A, 'pr' + stamp, null);
  await device(alice, 'alice');
  const page = alice.page;
  const id = q(alice.id);
  // The page's first look for new private chats (after load) has happened.
  await waitFor(() => page.evaluate(`_pmInboxPrefsReady&&_pmInboxScanned.has(${id})`), 'first private-chat check after load', 30000);
  const hasChat = nick => page.evaluate(`!!(queryBufs[${id}]&&queryBufs[${id}].has(${q(nick.toLowerCase())}))`);
  // Listed where the user looks for it: the Messages inbox (default), else a sidebar row.
  const listed = nick => page.evaluate(`(()=>{const n=${q(nick.toLowerCase())};
    if(!msgsTabEnabled())return [...document.querySelectorAll('.chan-item')].some(e=>String(e.dataset.target||'').toLowerCase()===n);
    if(!isMessagesActive())setActive(MSGS_CONN,MSGS_TARGET);
    return [...document.querySelectorAll('#chat-area .msgs-row')].some(r=>r.textContent.toLowerCase().includes(n));})()`);

  // Rounds 1-2: the socket dies while away (the app reconnects when brought back).
  // Round 3: the socket survives the pause but what arrived meanwhile was lost (the page was
  // frozen), so nothing reconnects: only the resume itself can find the new chat.
  for (const round of [1, 2, 3]) {
    const bob = await rawClient('pq' + round + stamp.slice(0, 4));
    const keep = round === 3;
    await page.evaluate('window.__realConnectWs=connectWs;connectWs=()=>{};window.__onmsg=ws.onmessage;ws.onmessage=()=>{};');
    const text = `hello from ${bob.nick} round ${round} ${stamp}`;
    bob.send(`PRIVMSG ${alice.nick} :${text}`);
    await pause(4000);   // the CryptIRC server stores it and sends it into the frozen page's socket
    if (keep) await page.evaluate('ws.onmessage=window.__onmsg;_lastWsActivity=Date.now();');
    else {
      await page.evaluate('try{ws.onclose=null;ws.close();}catch(_){}');
      await waitFor(() => page.evaluate('!_wsReady()'), `round ${round}: socket closed`, 10000);
    }
    check(`round ${round}: the page did not see the new chat while suspended`, !(await hasChat(bob.nick)));
    // Bring the app back the way a phone does (visibilitychange → resume → reconnect).
    await page.evaluate(`window.__evs=[];if(!window.__hooked){window.__hooked=1;const h=handleEvent;handleEvent=function(ev){try{const s=JSON.stringify(ev);if(s.includes(${q(bob.nick)}))window.__evs.push(ev.type+(ev.replayed?'(replayed)':'')+':'+s.slice(0,120));}catch(_){}return h.apply(this,arguments);};}`);
    await page.evaluate("connectWs=window.__realConnectWs;document.dispatchEvent(new Event('visibilitychange'))");
    const t0 = Date.now();
    const shown = await settles(() => hasChat(bob.nick), 30000);
    note(`round ${round}: events naming ${bob.nick}: ${q(await page.evaluate('window.__evs'))}`);
    note(`round ${round}: new chat with ${bob.nick} ${shown ? 'appeared after ' + (Date.now() - t0) + ' ms' : 'never appeared'}`);
    check(`round ${round}: the new private chat appears in the list after the app comes back (no restart)`, shown);
    check(`round ${round}: it is listed in Messages (or the sidebar)`, shown && await settles(() => listed(bob.nick), 5000));
    // Opening it shows the message that arrived while away.
    if (shown) {
      await page.evaluate(`setActive(${id},${q(bob.nick)})`);
      check(`round ${round}: opening it shows the message that arrived while away`,
        await settles(() => page.evaluate(`getBuf(${id},${q(bob.nick)}).some(m=>String(m.text).includes(${q(text)}))`), 20000));
    }
    bob.close();
    if (round < 3) await pause(16000);   // past the per-device re-check throttle
  }
  noPageErrors();
});
