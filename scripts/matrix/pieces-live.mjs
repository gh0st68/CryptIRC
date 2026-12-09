// Matrix (G-PIECES): a long encrypted DM whose IRC lines are delayed, reordered, dropped,
// repeated, or cut by a reconnect, on one IRC server type. Two CryptIRC installations (alice on
// IRC_PORT, bob on IRC_PORT_B) with a Signal chat set up over CTCP.
// The lines alice's page hands to its server for bob are held in the page (WebSocket.send is
// wrapped; nothing else of the app is touched) and released in the order a scenario needs, so
// the test does not depend on how the build cuts a message into lines. Every message is made of
// numbered words, so whatever bob is shown can be checked:
//  - never a row that joins words out of order or with a gap (a wrong merge),
//  - never any of it in clear over IRC,
//  - when every line arrives (late, reordered, repeated, after a reconnect): every word is shown,
//    and for in-order delivery as ONE row with the whole message,
//  - when a line is lost: what is shown is still correct, and later messages still decrypt.
// If the build sends a long message as a single line from the page, the scenarios that need
// several lines are reported as SKIP. Uses 2 IRC connections.
import {main, check, note, skip, waitFor, settles, pause, q, stamp, IRC_PORT, IRC_PORT_B, installation, account, device, compose,
  encryptedPair, hasMsg, noPageErrors} from './lib.mjs';

const N_WORDS = Number(process.env.PIECES_WORDS || 110);
let serial = 0;
function message() {
  const tag = 'P' + stamp + (serial++).toString(36) + 'w';
  const words = Array.from({length: N_WORDS}, (_, i) => `${tag}${i}`);
  return {tag, words, text: words.join(' ')};
}
const HOLD = `(()=>{if(window.__mx)return true;const orig=WebSocket.prototype.send;
  const mx=window.__mx={on:false,target:'',held:[],passed:0,closeAfter:0,gap:400};
  WebSocket.prototype.send=function(d){try{if(mx.on&&typeof d==='string'){const m=JSON.parse(d);
    if(m.type==='send'&&typeof m.raw==='string'&&m.raw.toLowerCase().startsWith(('PRIVMSG '+mx.target+' :').toLowerCase())){
      if(mx.closeAfter>0){mx.passed++;const r=orig.call(this,d);if(mx.passed>=mx.closeAfter){mx.closeAfter=0;mx.on=false;const s=this;setTimeout(()=>s.close(),50);}return r;}
      mx.held.push(d);return;}}}catch(_){}return orig.call(this,d);};
  mx.release=async idx=>{for(const i of idx){orig.call(ws,mx.held[i]);await new Promise(r=>setTimeout(r,mx.gap));}return idx.length;};
  return true;})()`;

main('pieces', async () => {
  const A = await installation('a'), B = await installation('b');
  const alice = await account(A, 'pa' + stamp, true, IRC_PORT);
  const bob = await account(B, 'pb' + stamp, true, IRC_PORT_B);
  await device(alice, 'alice');
  await device(bob, 'bob');
  await encryptedPair(alice, bob);
  await alice.page.evaluate(HOLD);

  // What bob is shown for message m: per row, the word numbers in order.
  const view = m => bob.page.evaluate(`(()=>{setActive(${q(bob.id)},${q(alice.nick)});if(typeof renderChat==='function')renderChat();
    const re=new RegExp(${q(m.tag)}+'(\\\\d+)','g');
    return [...document.querySelectorAll('#chat-area .msg-row')].map(r=>[...r.textContent.matchAll(re)].map(x=>Number(x[1]))).filter(a=>a.length);})()`);
  const consecutive = rows => rows.every(r => r.every((v, i) => i === 0 || v === r[i - 1] + 1));
  const seen = rows => new Set(rows.flat());
  const oneWhole = rows => rows.length === 1 && rows[0].length === N_WORDS && consecutive(rows);
  const clear = (m, at) => bob.obs.events.slice(at).some(e => e.type === 'irc_message' && e.from === alice.nick && String(e.text).includes(m.tag));
  // Send m with alice's lines for bob held; returns how many lines were held.
  const holdSend = async m => {
    await alice.page.evaluate(`(()=>{__mx.held=[];__mx.target=${q(bob.nick)};__mx.on=true;})()`);
    await compose(alice.page, alice.id, bob.nick, m.text);
    let n = -1, stable = 0;
    while (stable < 24) { const k = await alice.page.evaluate('__mx.held.length'); stable = k === n && k > 0 ? stable + 1 : 0; n = k; await pause(250); }
    await alice.page.evaluate('__mx.on=false');
    return n;
  };
  const release = idx => alice.page.evaluate(`__mx.release(${q(idx)})`);
  const range = n => Array.from({length: n}, (_, i) => i);
  let wait = 60000;   // grows with the number of lines a message takes (IRC pacing)

  // ── delayed: the first line now, the rest 15 s later ──
  let m = message(), at = bob.obs.events.length;
  const lines = await holdSend(m);
  note(`a ${m.text.length}-character message leaves alice's page as ${lines} line(s)`);
  const multi = lines >= 2;
  wait = 60000 + lines * 7000;   // UnrealIRCd fake lag: about (1 + bytes/90) s per line
  await release([0]);
  await pause(15000);
  const early = await view(m);
  check('delayed lines: while the rest is late, nothing wrong is shown (' + q(early.map(r => r.length)) + ')', consecutive(early));
  await release(range(lines).slice(1));
  check('delayed lines: once they arrive, bob sees ONE row with the whole message', await settles(async () => oneWhole(await view(m)), wait) ||
    (note('rows ' + q((await view(m)).map(r => [r[0], r.length]))), false));
  check('  … never in clear', !clear(m, at));

  if (!multi) {
    for (const s of ['reordered lines', 'a lost line', 'a repeated line', 'a reconnect between lines'])
      skip(s, 'this build sends the message as one line from the page');
  } else {
    // ── reordered: every line, last first ──
    m = message(); at = bob.obs.events.length;
    let n = await holdSend(m);
    await release(range(n).reverse());
    const okRe = await settles(async () => seen(await view(m)).size === N_WORDS, wait);
    const rowsRe = await view(m);
    note('reordered: bob shows rows ' + q(rowsRe.map(r => [r[0], r.length])));
    check('reordered lines: every word is shown', okRe);
    check('reordered lines: no row joins words out of order (no wrong merge)', consecutive(rowsRe));
    check('  … never in clear', !clear(m, at));

    // ── a lost line (the middle one) ──
    m = message(); at = bob.obs.events.length;
    n = await holdSend(m);
    const lost = Math.floor(n / 2);
    await release(range(n).filter(i => i !== lost));
    await settles(async () => seen(await view(m)).size >= N_WORDS - 10, wait);
    await pause(5000);
    const rowsLost = await view(m);
    note(`lost line ${lost + 1}/${n}: bob shows rows ` + q(rowsLost.map(r => [r[0], r.length])));
    check('a lost line: no row joins words across the gap (nothing wrong is shown)', consecutive(rowsLost) && !oneWhole(rowsLost));
    check('  … never in clear', !clear(m, at));
    const after = 'after the lost line ' + stamp;
    await compose(alice.page, alice.id, bob.nick, after);
    check('a lost line: the next message still decrypts', await settles(() => hasMsg(bob, alice.nick, after, {encrypted: true}), 45000));

    // ── a repeated line (the server or a bouncer replays one) ──
    m = message(); at = bob.obs.events.length;
    n = await holdSend(m);
    await release([...range(n), 0]);
    const okDup = await settles(async () => oneWhole(await view(m)), wait);
    await pause(3000);
    const rowsDup = await view(m);
    note('repeated line: rows ' + q(rowsDup.map(r => [r[0], r.length])));
    check('a repeated line: still ONE row with the whole message, nothing shown twice', okDup && oneWhole(rowsDup));

    // ── alice's IRC connection drops between the lines ──
    m = message(); at = bob.obs.events.length;
    n = await holdSend(m);
    await release([0]);
    await pause(1500);
    const mark = alice.obs.events.length;
    alice.obs.send({type: 'disconnect', id: alice.id});
    await alice.obs.waitAfter(mark, e => e.type === 'disconnected' && e.conn_id === alice.id, 'alice disconnected', 20000).catch(() => null);
    await pause(1500);
    alice.obs.send({type: 'connect', id: alice.id});
    await alice.obs.waitAfter(mark, e => e.type === 'connected' && e.conn_id === alice.id, 'alice reconnected', 60000);
    await waitFor(() => alice.page.evaluate(`!!networks.find(n=>n.config.id===${q(alice.id)})?.connected`), 'alice page sees the connection', 30000);
    await release(range(n).slice(1));
    const okRc = await settles(async () => seen(await view(m)).size === N_WORDS, wait);
    const rowsRc = await view(m);
    note('IRC reconnect between lines: rows ' + q(rowsRc.map(r => [r[0], r.length])));
    check('IRC reconnect between the lines: every word arrives, nothing wrong is shown', okRc && consecutive(rowsRc));
    check('  … as one row', oneWhole(rowsRc));
    check('  … never in clear', !clear(m, at));
  }

  // ── the page's own connection to its server drops right after the first line ──
  m = message(); at = bob.obs.events.length;
  await alice.page.evaluate(`(()=>{__mx.target=${q(bob.nick)};__mx.passed=0;__mx.closeAfter=1;__mx.on=true;})()`);
  await compose(alice.page, alice.id, bob.nick, m.text);
  const okWs = await settles(async () => oneWhole(await view(m)), wait + 30000);
  note('page socket dropped after the first line: rows ' + q((await view(m)).map(r => [r[0], r.length])));
  check('the page\'s socket drops mid-message: after it reconnects bob gets ONE row with the whole message', okWs);
  check('  … never in clear', !clear(m, at));
  await alice.page.evaluate('__mx.on=false;__mx.closeAfter=0');

  // The chat still works both ways.
  const x = 'still fine from alice ' + stamp, y = 'still fine from bob ' + stamp;
  await compose(alice.page, alice.id, bob.nick, x);
  await compose(bob.page, bob.id, alice.nick, y);
  check('afterwards the chat works both ways, encrypted', await settles(() => hasMsg(bob, alice.nick, x, {encrypted: true}), 45000) &&
    await settles(() => hasMsg(alice, bob.nick, y, {encrypted: true}), 45000));
  noPageErrors();
});
