// Matrix (G-PREV): the build under test next to the PREVIOUS release (default 0.5.48:
// PREV_CRYPTIRC_BIN / PREV_CRYPTIRC_CORE_BIN) on one IRC server type — people do not all upgrade
// at once. Installations: NEW (n1, n2 on IRC_PORT) and PREV (o on IRC_PORT_B), plus an ordinary
// client watching the channel. (0.5.46 has its own test: scripts/test-r2-compat-live.mjs.)
//  (1) new asks prev for encryption (/encrypt on, CTCP): post-quantum session, short and long
//      messages both ways, each one row with the whole text on both sides;
//  (2) prev asks another new user: the same, started from the other side;
//  (3) encrypted reactions both ways (chips, never lines);
//  (4) a shared-key channel made by the prev user: long and short messages both ways, the
//      ordinary client sees only ciphertext;
//  (5) nothing in clear, no CTCP or wire text shown anywhere, no page errors.
// Lines "# view" record what the previous release shows where they differ. Uses 4 IRC connections.
import {main, check, skip, note, waitFor, settles, pause, q, stamp, IRC_PORT, IRC_PORT_B, ENV, CRYPTIRC_BIN, CRYPTIRC_CORE_BIN, installation,
  account, device, compose, hasMsg, shownRows, join, rawClient, said, encryptOn, dmKey, reactionRow, reactionButton, leaked,
  promptOpen, promptInput, noPageErrors, ensureConnected} from './lib.mjs';

const PREV_WEB = ENV.PREV_CRYPTIRC_BIN || CRYPTIRC_BIN, PREV_CORE = ENV.PREV_CRYPTIRC_CORE_BIN || CRYPTIRC_CORE_BIN;
const words = n => {
  const id = stamp + Math.random().toString(36).slice(2, 6);
  let s = `S${id}`;
  for (let i = 0; s.length < n - 12; i++) s += ' ' + ['alpha', 'bravo', 'charlie', 'delta', 'echo', '👨‍👩‍👧', '🇺🇦', 'foxtrot'][i % 8];
  return {text: (s + ` E${id}`).slice(0, n + 20), start: `S${id}`};
};

const same = (a, b) => String(a || '').toLowerCase() === String(b || '').toLowerCase();
// What became of the lines `from` sent to `target` since `mark`, as `to` sees them (in `conv`): the send
// frames of its page, its "echoes", what `to`'s server received from it, and why lines stopped
// (flood control). The echo count is a server confirmation only with echo-message (Bahamut has
// none: CryptIRC echoes locally there).
function pieceTrace(from, to, target, conv, mark) {
  const fe = from.obs.events.slice(mark.fromEv), te = to.obs.events.slice(mark.toEv);
  return {
    sent: from.page.frames.slice(mark.frames).filter(f => f.includes('"type":"send"') && f.includes(`"raw":"PRIVMSG ${target} :`)).length,
    echoed: fe.filter(e => e.type === 'irc_echo' && same(e.target, target)).length,
    received: te.filter(e => e.type === 'irc_message' && same(e.from, from.nick) && same(e.target, conv)).length,
    why: fe.filter(e => ['disconnected', 'reconnecting'].includes(e.type) || /excess flood|throttled due to flooding|closing link/i.test(String(e.text || '')))
      .map(e => e.type + ' ' + String(e.text || e.reason || '').slice(0, 80)),
  };
}
// After flood control cut the previous release off mid-message: the rest of that message still
// waits in its send queue and would only flood it off again after a reconnect (Bahamut) —
// drop it (as "not sent", what that release does when its session ends), then reconnect.
async function recover(acct) {
  const left = await acct.page.evaluate(`typeof _failRateQueue==='function'?(()=>{const n=_rateQueue.length;_failRateQueue();return n;})():-1`).catch(() => -1);
  if (left > 0) note(`${acct.nick}: dropped the ${left} lines of the cut-off message still queued`);
  for (let i = 0; i < 3 && await ensureConnected(acct); i++) await pause(5000);
  if (!await acct.page.evaluate(`!!networks.find(n=>n.config.id===${q(acct.id)})?.connected`).catch(() => false)) note(`${acct.nick} is still not connected`);
}

main('prev', async () => {
  if (PREV_WEB === CRYPTIRC_BIN) note('PREV_CRYPTIRC_BIN not set: both sides run the build under test');
  const N = await installation('new'), O = await installation('prev', {web: PREV_WEB, core: PREV_CORE});
  const n1 = await account(N, 'vn' + stamp, true, IRC_PORT);
  const n2 = await account(N, 'vm' + stamp, true, IRC_PORT);
  const o = await account(O, 'vo' + stamp, true, IRC_PORT_B);
  const plain = await rawClient('vp' + stamp);
  const version = await fetch(O.base + '/').then(r => r.text()).then(t => (t.match(/v?(\d+\.\d+\.\d+)/) || [])[1]).catch(() => null);
  note(`previous release web ${PREV_WEB} (page says ${version})`);
  await device(n1, 'n1'); await device(n2, 'n2'); await device(o, 'prev');
  const whole = async (acct, peer, t) => { const r = await shownRows(acct, peer, t.start); return r.length === 1 && r[0].text.includes(t.text); };
  const exchange = async (a, b, label) => {
    for (const [from, to] of [[a, b], [b, a]]) {
      const short = `${label} short ${from === o ? 'from prev' : 'from new'} ${stamp}`;
      const at = to.obs.events.length;
      await compose(from.page, from.id, to.nick, short);
      check(`${label}: ${from === o ? 'prev → new' : 'new → prev'} short message decrypted`, await settles(() => hasMsg(to, from.nick, short, {encrypted: true}), 60000) &&
        !to.obs.events.slice(at).some(e => e.type === 'irc_message' && String(e.text).includes(short)));
      for (const n of [1000, 3000]) {
        const t = words(n), at2 = to.obs.events.length;
        const {cutOff} = await longMessage(from, to, to.nick, from.nick, t,
          `${label}: ${from === o ? 'prev → new' : 'new → prev'} ${n}-char message: one whole row at the recipient`, label);
        check(`  … never in clear`, !to.obs.events.slice(at2).some(e => e.type === 'irc_message' && String(e.text).includes(t.start)));
        if (cutOff) skip(`  … the sender's own copy is one whole row`, 'IRC flood control disconnected the previous release mid-message');
        else check(`  … the sender's own copy is one whole row`, await settles(() => whole(from, to.nick, t), 30000));
      }
    }
  };
  // A long message `t` from `from` (to `target`; `to` shows it in `conv`): one whole row at the
  // recipient. UnrealIRCd fake lag: minutes for 3000 chars — 0.5.48 sends ~114 lines for it, and
  // under load they keep arriving past 90 s + 250 ms/char: wait while lines still arrive (no line
  // for 60 s ends it; 30 min at most). A previous-release sender whose lines the IRC server
  // stopped taking (see pieceTrace) is not waited for once nothing more arrives.
  // 0.5.48 sends a long message as many small, unpaced v3 pieces (Signal: ~41 bytes of text
  // each, 1000 chars ≈ 39 lines, 3000 ≈ 114, ~2 lines/s). A server whose flood control drops
  // them (Solanum "throttled due to flooding") or disconnects the sender (UnrealIRCd, Bahamut
  // "Excess Flood") keeps the rest from ever reaching this release: an older-release limitation,
  // not something the receiver can rebuild — reported as SKIP with the evidence. What this
  // release must still do: open every line its IRC connection got (checked).
  const longMessage = async (from, to, target, conv, t, name, label) => {
    const at2 = to.obs.events.length;
    const mark = {frames: from.page.frames.length, fromEv: from.obs.events.length, toEv: at2,
      rows: await to.page.evaluate(`getBuf(${q(to.id)},${q(conv)}).length`)};
    await compose(from.page, from.id, target, t.text);
    let seen = -1, quiet = Date.now(), ok = false;
    const began = Date.now(), base = 90000 + t.text.length * 250;
    for (;;) {
      if (await whole(to, conv, t).catch(() => false)) { ok = true; break; }
      const got = to.obs.events.slice(at2).filter(e => e.type === 'irc_message' && same(e.from, from.nick)).length;
      if (got !== seen) { seen = got; quiet = Date.now(); }
      const el = Date.now() - began, idle = Date.now() - quiet;
      if (from === o && pieceTrace(from, to, target, conv, mark).why.length && idle > 30000) break;
      if (el > base && (idle > 60000 || el > 1800000)) break;
      await pause(300);
    }
    if (ok) { check(name, true); return {ok, cutOff: false}; }
    note('view rows: ' + q((await shownRows(to, conv, t.start)).map(r => ({len: r.text.length, whole: r.text.includes(t.text)}))) +
      ' last lines ' + q((await to.page.evaluate(`getBuf(${q(to.id)},${q(conv)}).slice(-3).map(m=>String(m.text).slice(0,100))`))));
    const tr = pieceTrace(from, to, target, conv, mark);
    // The recipient's rows since the message: which pieces it opened (missing, repeated, out of
    // order) and what else landed between them — what the join (app.js _contCollect) saw.
    const rows = await to.page.evaluate(`(()=>{const rows=getBuf(${q(to.id)},${q(conv)}).slice(${mark.rows});
      const idx=[],other=[],at=[];let n=0;rows.forEach((m,k)=>{const w=m._dmHistoryWire||m._pskHistoryWire;const p=w&&typeof e2ePieceOf==='function'?e2ePieceOf(w):null;
        if(p)n=Math.max(n,p.n);
        if(p&&m.encrypted&&(m._dmHistoryState||m._pskHistoryState)==='ready'){idx.push(p.i);at.push([k,p.i,m.kind]);}
        else other.push([k,m.kind,String(m.from||''),m.encrypted?'enc':'',(m._dmHistoryState||m._pskHistoryState||''),String(m.text).slice(0,50)]);});
      const seen=new Set(),dup=[],order=[];idx.forEach((i,k)=>{if(seen.has(i))dup.push(i);seen.add(i);if(k&&i!==idx[k-1]+1)order.push([idx[k-1],i]);});
      const miss=[];for(let i=0;i<n;i++)if(!seen.has(i))miss.push(i);
      return {pieces:n,opened:idx.length,missing:miss.slice(0,20),repeated:dup.slice(0,20),breaks:order.slice(0,20),other:other.slice(0,12),at:at.slice(0,40)};})()`);
    note(`${name.replace(/: one whole row.*/, '')}: ${rows.pieces} pieces; the ${from === o ? 'previous release' : 'build under test'} sent ${tr.sent} lines, ` +
      `echoed ${tr.echoed}, the recipient's server got ${tr.received}${tr.why.length ? '; ' + q(tr.why.slice(0, 3)) : ''}; recipient rows ${q(rows)}`);
    if (from !== o) { check(name, false); return {ok, cutOff: false}; }
    const cut = rows.pieces > 0 && tr.received < rows.pieces && (tr.why.length > 0 || tr.sent < rows.pieces);
    if (!cut) { check(name, false); await ensureConnected(o); return {ok, cutOff: false}; }
    check(`${label}: this release opened every piece its IRC connection got from the previous release (${rows.opened} of ${tr.received}, none repeated)`,
      rows.opened >= tr.received && tr.received > 0 && !rows.repeated.length);
    skip(name, `older-release limitation: only ${tr.received} of its ${rows.pieces} unpaced pieces got through IRC`);
    await recover(o);
    return {ok, cutOff: tr.why.some(w => /^disconnected|^reconnecting|excess flood|closing link/i.test(w))};
  };
  // (1) new asks prev
  await encryptOn(n1, o);
  check('new → prev: /encrypt on gives a post-quantum session', await n1.page.evaluate(`E2E.dmSessions[${dmKey(n1, o.nick)}].pqxdh===1`));
  const hello = 'hello prev ' + stamp;
  await compose(n1.page, n1.id, o.nick, hello);
  check('new → prev: the first message is decrypted by the previous release', await settles(() => hasMsg(o, n1.nick, hello, {encrypted: true}), 60000));
  await compose(o.page, o.id, n1.nick, '/encrypt on ' + n1.nick);
  await settles(() => o.page.evaluate(`!!E2E.dmSessions[${dmKey(o, n1.nick)}] && !E2E._pendingOn?.[${dmKey(o, n1.nick)}]`), 60000);
  await exchange(n1, o, 'new asked prev');
  // (2) prev asks another new user
  await ensureConnected(o);
  await encryptOn(o, n2);
  const hello2 = 'hello from prev ' + stamp;
  await compose(o.page, o.id, n2.nick, hello2);
  check('prev → new: the previous release\'s request works, new decrypts', await settles(() => hasMsg(n2, o.nick, hello2, {encrypted: true}), 60000));
  await compose(n2.page, n2.id, o.nick, '/encrypt on ' + o.nick);
  await settles(() => n2.page.evaluate(`!!E2E.dmSessions[${dmKey(n2, o.nick)}] && !E2E._pendingOn?.[${dmKey(n2, o.nick)}]`), 60000);
  await exchange(o, n2, 'prev asked new');
  // (3) reactions both ways (Signal chat)
  const react = async (acct, peer, text, emoji) => {
    await acct.page.evaluate(`_sidebarActivate(${q(acct.id)},${q(peer)})`);
    await waitFor(() => acct.page.evaluate(`(()=>{const r=${reactionRow(text)};return !!r&&!!messageReactionFor(r);})()`), acct.nick + ' can react', 30000);
    return acct.page.evaluate(reactionButton(text, emoji));
  };
  const chip = (acct, peer, text, emoji) => settles(() => acct.page.evaluate(`(()=>{const m=getBuf(${q(acct.id)},${q(peer)}).find(m=>m.text===${q(text)});
    const st=m?.reactionRef&&chatReactions.get(reactionKey(${q(acct.id)},${q(peer)},m.reactionRef,true));return !!(st&&st.entries.has(${q(emoji)}));})()`), 30000);
  const fromPrev = `new asked prev short from prev ${stamp}`, fromNew = `new asked prev short from new ${stamp}`;
  check('new reacts 👍 to the prev user\'s encrypted message', await react(n1, o.nick, fromPrev, '👍'));
  check('  … the previous release shows the chip', await chip(o, n1.nick, fromPrev, '👍'));
  check('prev reacts ❤️ to the new user\'s encrypted message', await react(o, n1.nick, fromNew, '❤️'));
  check('  … the new build shows the chip', await chip(n1, o.nick, fromNew, '❤️'));
  // (4) a shared-key channel made by the prev user
  const chan = '#vk' + stamp;
  await join(o, chan); await join(n1, chan);
  plain.send('JOIN ' + chan);
  await waitFor(() => plain.lines.some(l => l.includes(' 366 ') && l.includes(chan)), 'ordinary client joined');
  o.obs.send({type: 'send', conn_id: o.id, raw: `MODE ${chan} +F off`});
  await o.page.evaluate(`void handleEncryptCommand(['keygen'],${q(o.id)},${q(chan)})`);
  await waitFor(() => o.page.evaluate(`${promptOpen}&&document.getElementById('custom-prompt-msg').textContent.includes('Copy this key and share it')`), 'prev key prompt');
  const code = await o.page.evaluate(`${promptInput}.value`);
  await o.page.evaluate("document.getElementById('custom-prompt-ok').click()");
  await compose(n1.page, n1.id, chan, '/encrypt add ' + code);
  await waitFor(() => n1.page.evaluate(`e2eTargetState(${q(chan)},{conn_id:${q(n1.id)}}).mode==='psk'`).catch(() => false), 'new uses the prev key', 30000);
  for (const [from, to] of [[o, n1], [n1, o], [o, n1]]) {
    for (const t of [{text: `channel short ${from === o ? 'prev' : 'new'} ${stamp}${Math.random().toString(36).slice(2, 5)}`}, words(1000)]) {
      t.start ||= t.text;
      await longMessage(from, to, chan, chan, t, `shared-key channel: ${from === o ? 'prev → new' : 'new → prev'} ${t.text.length}-char message, one whole row`,
        'shared-key channel');
    }
  }
  check('shared-key channel: the ordinary client got only ciphertext', !said(plain, o.nick, chan).concat(said(plain, n1.nick, chan)).some(t => / short |alpha bravo/.test(t)));
  // (5) nothing leaked as text anywhere
  for (const a of [n1, n2, o]) {
    const all = await a.page.evaluate('Object.values(buffers).flat().map(m=>String(m.text))');
    check(`${a.nick}${a === o ? ' (prev)' : ''}: no CTCP or wire text shown in any window`, !all.some(leaked) || (note('leaked: ' + q(all.filter(leaked).slice(0, 3).map(t => t.slice(0, 80)))), false));
  }
  noPageErrors();
});
