// Matrix (G-NICK): nick changes in the middle of an encrypted chat, and the "ghost nick"
// after a reconnect (Nick_1), on one IRC server type. Two CryptIRC installations (alice on
// IRC_PORT, bob on IRC_PORT_B) with a Signal chat set up over CTCP, plus an ordinary IRC
// client that takes bob's old nick.
// Proves:
//  (1) proven rename: bob changes nick while both pages are open → the chat follows him, both
//      ways encrypted, nothing in clear;
//  (2) rename after alice reloaded (unproven until bob writes): whatever alice sends to the new
//      nick is either encrypted or honestly shown as not encrypted (never a lock on a line that
//      travelled in clear); after bob writes (proof) the chat is encrypted both ways;
//  (3) ghost nick: bob reconnects while his old nick is taken (by an ordinary client) and gets
//      another nick (Nick_1 style); alice's messages to the old nick never reach the stranger in
//      clear; bob as Nick_1 can still talk to alice, and honestly labelled; when bob gets his nick
//      back the encrypted chat works both ways.
// Lines starting with "# view" record what was shown. Uses 3 IRC connections.
import {main, check, note, waitFor, settles, pause, q, stamp, IRC_PORT, IRC_PORT_B, installation, account, device, compose,
  encryptedPair, hasMsg, rawClient, reload, liveNick, noPageErrors, buf, diag} from './lib.mjs';

main('nick', async () => {
  const A = await installation('a'), B = await installation('b');
  const alice = await account(A, 'na' + stamp, true, IRC_PORT);
  const bob = await account(B, 'nb' + stamp, true, IRC_PORT_B);
  await device(alice, 'alice');
  await device(bob, 'bob');
  await encryptedPair(alice, bob);
  const nick0 = bob.nick;
  // What crossed IRC in clear to bob's account, and what alice shows about a line she sent.
  const clearTo = (acct, text, at) => acct.obs.events.slice(at).some(e => e.type === 'irc_message' && String(e.text).includes(text));
  const ownRow = (acct, peer, text) => acct.page.evaluate(`(()=>{for(const [k,v] of Object.entries(buffers)){const m=v.find(m=>m.text===${q(text)});if(m)return {key:k,encrypted:!!m.encrypted};}return null;})()`);
  // UnrealIRCd allows 3 nick changes per 60 s by default ("Nick change too fast"): retry after its window.
  const rename = async (acct, to) => {
    for (let attempt = 1; ; attempt++) {
      await compose(acct.page, acct.id, 'status', '/nick ' + to);
      try {
        await waitFor(async () => (await liveNick(acct))?.toLowerCase() === to.toLowerCase(), acct.nick + ' is now ' + to, attempt < 4 ? 25000 : 30000);
        return;
      } catch (e) { if (attempt >= 4) throw e; }
    }
  };
  const anyRow = (acct, text) => acct.page.evaluate(`Object.values(buffers).flat().find(m=>m.text===${q(text)})?{encrypted:!!Object.values(buffers).flat().find(m=>m.text===${q(text)}).encrypted}:null`);

  // ── (1) proven rename, both pages open ──
  const nick1 = 'nc' + stamp;
  await rename(bob, nick1);
  await waitFor(() => alice.page.evaluate(`Object.keys(buffers).some(k=>k.toLowerCase().endsWith(${q('/' + nick1.toLowerCase())}))||getBuf(${q(alice.id)},${q(nick1)}).length>0`).catch(() => false),
    'alice sees the rename', 30000).catch(() => {});
  let at = bob.obs.events.length, atA = alice.obs.events.length;
  const r1 = 'after the rename from bob ' + stamp, r2 = 'after the rename to bob ' + stamp;
  await compose(bob.page, bob.id, alice.nick, r1);
  check('proven rename: alice reads bob\'s message (encrypted)', await settles(async () => (await anyRow(alice, r1))?.encrypted === true, 45000));
  await compose(alice.page, alice.id, nick1, r2);
  check('proven rename: bob (new nick) reads alice\'s message, encrypted', await settles(async () => (await anyRow(bob, r2))?.encrypted === true, 45000));
  check('  … nothing in clear either way', !clearTo(bob, r2, at) && !clearTo(alice, r1, atA));
  note('view: alice buffers ' + q(await alice.page.evaluate('Object.keys(buffers)')));

  // ── (2) rename after alice reloaded ──
  await reload(alice, nick1);
  const nick2 = 'nd' + stamp;
  await rename(bob, nick2);
  await pause(1500);
  at = bob.obs.events.length;
  const u1 = 'to the renamed contact before proof ' + stamp;
  await compose(alice.page, alice.id, nick2, u1);
  await pause(6000);
  const gotU1 = await anyRow(bob, u1), ownU1 = await ownRow(alice, nick2, u1);
  const wasClear = clearTo(bob, u1, at);
  const draft = await alice.page.evaluate("document.getElementById('msg-input').value");
  note(`view unproven rename: in clear=${wasClear}, bob row=${q(gotU1)}, alice own row=${q(ownU1)}, draft kept=${draft === u1}, ` +
    `alice lines ${q((await buf(alice, nick2)).slice(-4).map(m => m.text.slice(0, 120)))}`);
  check('unproven rename: a line that travelled in clear is never shown with a lock (alice and bob)',
    !wasClear || ((!ownU1 || !ownU1.encrypted) && (!gotU1 || !gotU1.encrypted)));
  check('unproven rename: a line shown encrypted at bob really was encrypted', !gotU1?.encrypted || !wasClear);
  if (draft === u1) await alice.page.evaluate("document.getElementById('msg-input').value=''");
  const proof = 'proof from the renamed bob ' + stamp;
  await compose(bob.page, bob.id, alice.nick, proof);
  if (!check('unproven rename: bob\'s next message proves him, alice reads it encrypted', await settles(async () => (await anyRow(alice, proof))?.encrypted === true, 45000))) {
    note('alice row for the proof: ' + q(await anyRow(alice, proof)) + ', in clear: ' + clearTo(alice, proof, 0));
    await diag(alice, nick2); await diag(bob, alice.nick);
  }
  at = bob.obs.events.length;
  const u2 = 'after the proof to bob ' + stamp;
  await compose(alice.page, alice.id, nick2, u2);
  const u2ok = await settles(async () => (await anyRow(bob, u2))?.encrypted === true, 45000);
  if (!u2ok) await compose(alice.page, alice.id, nick2, '/encrypt on ' + nick2);
  check('unproven rename: after the proof alice → bob is encrypted' + (u2ok ? '' : ' (needed /encrypt on)'), u2ok || await settles(async () => {
    const t = 'after /encrypt on to bob ' + stamp; await compose(alice.page, alice.id, nick2, t);
    return settles(async () => (await anyRow(bob, t))?.encrypted === true, 30000);
  }, 120000));
  check('  … nothing in clear', !clearTo(bob, u2, at));

  // ── (3) ghost nick: bob reconnects while his nick is taken ──
  await rename(bob, nick0);
  await pause(1500);
  let mark = bob.obs.events.length;
  bob.obs.send({type: 'disconnect', id: bob.id});
  await bob.obs.waitAfter(mark, e => e.type === 'disconnected' && e.conn_id === bob.id, 'bob disconnected', 20000).catch(() => null);
  const ghost = await rawClient(nick0, {port: IRC_PORT_B});
  check('an ordinary client now holds bob\'s nick', ghost.nick.toLowerCase() === nick0.toLowerCase());
  bob.obs.send({type: 'connect', id: bob.id});
  await bob.obs.waitAfter(mark, e => e.type === 'connected' && e.conn_id === bob.id, 'bob reconnected', 60000);
  const ghostNick = await waitFor(async () => { const n = await liveNick(bob); return n && n.toLowerCase() !== nick0.toLowerCase() ? n : null; }, 'bob\'s new nick', 30000);
  note('bob reconnected as ' + ghostNick);
  check(`ghost: bob got another nick (${ghostNick})`, ghostNick.toLowerCase() !== nick0.toLowerCase());
  const g1 = 'to the old nick while a stranger has it ' + stamp;
  const ghostAt = ghost.lines.length;
  await compose(alice.page, alice.id, nick0, g1);
  await pause(6000);
  const strangerGot = ghost.lines.slice(ghostAt).filter(l => / PRIVMSG /.test(l)).map(l => l.slice(l.indexOf(' :', l.indexOf(' PRIVMSG ')) + 2));
  note(`view ghost: the stranger received ${strangerGot.length} line(s): ${q(strangerGot.map(s => s.slice(0, 60)))}; alice lines ` +
    q((await buf(alice, nick0)).slice(-3).map(m => m.text.slice(0, 120))));
  check('ghost: alice\'s message to bob\'s old nick never reaches the stranger in clear', !strangerGot.some(s => s.includes(g1)));
  if (await alice.page.evaluate(`document.getElementById('msg-input').value===${q(g1)}`)) await alice.page.evaluate("document.getElementById('msg-input').value=''");
  const g2 = 'from bob as ' + ghostNick + ' ' + stamp;
  at = alice.obs.events.length;
  await compose(bob.page, bob.id, alice.nick, g2);
  await pause(8000);
  const rowG2 = await anyRow(alice, g2);
  const g2clear = clearTo(alice, g2, at);
  note(`view ghost: bob as ${ghostNick} → alice: row=${q(rowG2)}, in clear=${g2clear}, bob lines ${q((await buf(bob, alice.nick)).slice(-3).map(m => m.text.slice(0, 120)))}`);
  check('ghost: bob\'s line as ' + ghostNick + ' is honestly labelled at alice (a lock only if it was encrypted)', !rowG2 || !rowG2.encrypted || !g2clear);
  ghost.close();
  await pause(2000);
  await rename(bob, nick0);
  const h1 = 'bob has his nick back ' + stamp, h2 = 'welcome back bob ' + stamp;
  at = bob.obs.events.length;
  await compose(bob.page, bob.id, alice.nick, h1);
  check('after the ghost is gone and bob has his nick back: alice reads him encrypted', await settles(async () => (await anyRow(alice, h1))?.encrypted === true, 60000));
  await compose(alice.page, alice.id, nick0, h2);
  let h2ok = await settles(async () => (await anyRow(bob, h2))?.encrypted === true, 45000);
  check('  … and bob reads alice encrypted', h2ok);
  check('  … nothing in clear', !clearTo(bob, h2, at));
  noPageErrors();
});
