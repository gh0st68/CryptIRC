// Matrix (G-LONG): short and long messages, end to end, on one IRC server type.
// Two CryptIRC installations (alice on IRC_PORT, bob on IRC_PORT_B = the linked server where
// there is one) with an encrypted (Signal, set up over CTCP) private chat, a shared-key
// channel, and an ordinary IRC client (raw socket, no CAP).
// Proves, for 100 / 370 / 1000 / 3000 characters, emoji (ZWJ family, flags, tag-sequence flag,
// skin tones), non-Latin text and long links:
//  (1) an encrypted DM arrives as ONE row with exactly the text, on both sides, live and
//      after a reload; nothing of it ever travels in clear;
//  (2) back-to-back long messages from both sides at once arrive whole, in order, and nobody
//      is disconnected for flooding;
//  (3) a shared-key channel: long messages are read whole by the other member (on the other
//      server), the ordinary client gets only ciphertext;
//  (4) CryptIRC to an ordinary client (private and channel, not encrypted): every line fits
//      the IRC limit (≤ 512 bytes with the sender's real prefix) and the client gets the
//      whole text (only the spaces where a line was cut may be missing); a message too long
//      for ordinary IRC is refused visibly and nothing is sent (or, if the build sends it, it
//      arrives whole).
// Uses 3 IRC connections. Env: see lib.mjs; LONG_SIZES (default "100,370,1000,3000").
import {main, check, note, skip, waitFor, settles, pause, q, stamp, IRC_PORT, IRC_PORT_B, LINKED, installation, account, device, compose,
  shownRows, reload, rawClient, said, encryptedPair, join, hasLine, noPageErrors, promptOpen, promptInput, accounts, diag, ensureConnected} from './lib.mjs';

const SIZES = (process.env.LONG_SIZES || '100,370,1000,3000').split(',').map(Number);
// How long one character may take to arrive. v0.5.48 sends about one IRC line per 25-40 characters
// of an encrypted message, and UnrealIRCd's fake lag holds each ~400-byte line about 5 s:
// 3000 characters take up to ~10 minutes there.
const LONG_MS_PER_CHAR = Number(process.env.LONG_MS_PER_CHAR || 250);
const WORDS = 'the quick brown fox jumps over a lazy dog while seven wizards quietly hex jolly zebras near the old harbour'.split(' ');
const EMOJI = ['👨‍👩‍👧‍👦', '🏳️‍🌈', '🇺🇦', '🇯🇵', '🏴󠁧󠁢󠁳󠁣󠁴󠁿', '👍🏽', '🧑🏿‍💻', '❤️', 'こんにちは', 'Ünïcödé', 'Привет', '😂', '🤌🏼', '1️⃣'];
const URLS = n => [`https://example.com/a/very/long/path/segment-${n}/another-segment/and-more?query=${'x'.repeat(40)}&id=${n}#frag-${n}`,
  `https://irc.example.org/logs/${stamp}/${n}/${'abcdefghij'.repeat(6)}`];
// A text of exactly `n` code points (emoji: grapheme-aware, never cut inside one), with
// unique start/end markers so pieces and rows can be told apart.
let serial = 0;
function makeText(n, kind = 'ascii') {
  const id = `${stamp}${(serial++).toString(36)}`;
  const start = `S${id}`, end = `E${id}`;
  const cps = s => [...s].length;
  let body = '', i = 0;
  const room = n - cps(start) - cps(end) - 2;
  while (true) {
    let next;
    if (kind === 'emoji') next = i % 3 === 0 ? EMOJI[i % EMOJI.length] : WORDS[i % WORDS.length];
    else if (kind === 'links') next = i % 6 === 2 ? URLS(i)[i % 2] : WORDS[i % WORDS.length];
    else next = WORDS[i % WORDS.length];
    const add = (body ? ' ' : '') + next;
    if (cps(body) + cps(add) > room) break;
    body += add; i++;
  }
  body = body.padEnd(body.length + (room - cps(body)), '.');
  const text = `${start} ${body} ${end}`;
  return {text, start, end, kind, n: cps(text)};
}
const urlsIn = t => t.text.match(/https:\/\/\S+/g) || [];

main('long', async () => {
  const A = await installation('a'), B = await installation('b');
  const alice = await account(A, 'la' + stamp, true, IRC_PORT);
  const bob = await account(B, 'lb' + stamp, true, IRC_PORT_B);
  const plain = await rawClient('lp' + stamp);
  check(`two installations, IRC ports ${IRC_PORT}/${IRC_PORT_B}${LINKED ? ' (linked)' : ''}, an ordinary client`, A.base !== B.base);
  await device(alice, 'alice');
  await device(bob, 'bob');
  await encryptedPair(alice, bob);
  check('an encrypted chat both ways (CTCP key exchange)', true);

  const wireFrom = (acct, from, at = 0) => acct.obs.events.slice(at).filter(e => e.type === 'irc_message' && e.from === from).map(e => String(e.text));
  const inClear = (acct, from, t, at) => wireFrom(acct, from, at).some(x => x.includes(t.start) || x.includes(t.end));
  const rowsOf = (acct, peer, t, page) => shownRows(acct, peer, t.start, page);
  const whole = async (acct, peer, t, page) => {
    const rows = await rowsOf(acct, peer, t, page);
    return rows.length === 1 && rows[0].text.includes(t.text);
  };
  const encryptedRow = (acct, peer, t) => acct.page.evaluate(`getBuf(${q(acct.id)},${q(peer)}).filter(m=>String(m.text).includes(${q(t.start)})).every(m=>m.encrypted)`);
  const linksOk = (acct, peer, t) => acct.page.evaluate(`(()=>{setActive(${q(acct.id)},${q(peer)});
    const r=[...document.querySelectorAll('#chat-area .msg-row')].find(r=>r.textContent.includes(${q(t.start)}));
    const hrefs=r?[...r.querySelectorAll('a[href]')].map(a=>a.href):[];return ${q(urlsIn(t))}.every(u=>hrefs.some(h=>h===u||decodeURI(h)===u));})()`);
  const describe = async (acct, peer, t) => q((await rowsOf(acct, peer, t)).map(r => ({len: [...r.text].length, whole: r.text.includes(t.text), marker: r.marker})));

  // ── (1) encrypted DMs, every size and kind, alice → bob and bob → alice ──
  const sent = [];
  const dm = async (from, to, t, label) => {
    const at = to.obs.events.length;
    const t0 = Date.now();
    await compose(from.page, from.id, to.nick, t.text);
    const ok = await settles(() => whole(to, from.nick, t), 90000 + t.n * LONG_MS_PER_CHAR);
    const ms = Date.now() - t0;
    const wireLines = wireFrom(to, from.nick, at).length;
    if (!check(`encrypted DM ${label} (${t.n} chars, ${t.kind}) ${from === alice ? 'alice → bob' : 'bob → alice'}: one row with exactly the text at the recipient (${wireLines} IRC lines, ${ms} ms)`, ok))
      { note('recipient rows: ' + await describe(to, from.nick, t)); await diag(from, to.nick); await diag(to, from.nick);
        check(`  … ${from.nick} stayed connected`, !(await ensureConnected(from))); await ensureConnected(to); }
    check(`  … shown encrypted, and the sender's own copy is one row`, await encryptedRow(to, from.nick, t) && await settles(() => whole(from, to.nick, t), 20000));
    check(`  … never in clear over IRC`, !inClear(to, from.nick, t, at));
    if (t.kind === 'links') check('  … every link is one whole clickable link', await linksOk(to, from.nick, t));
    sent.push({from, to, t});
  };
  for (const n of SIZES) await dm(alice, bob, makeText(n), n + '');
  for (const n of SIZES.filter(n => n >= 370)) await dm(alice, bob, makeText(n, 'emoji'), 'emoji');
  await dm(alice, bob, makeText(Math.min(1000, Math.max(...SIZES)), 'links'), 'links');
  await dm(bob, alice, makeText(Math.max(...SIZES)), 'reply');
  await dm(bob, alice, makeText(Math.min(1000, Math.max(...SIZES)), 'emoji'), 'emoji reply');

  // ── (2) back-to-back long messages from both sides at once ──
  const burstA = [1000, 1000, 1000, Math.max(...SIZES)].map(n => makeText(n));
  const burstB = [1000, 1000].map(n => makeText(n, 'emoji'));
  const disc = [alice, bob].map(a => a.obs.events.length);
  const t0 = Date.now();
  for (let i = 0; i < Math.max(burstA.length, burstB.length); i++) {
    if (burstA[i]) await compose(alice.page, alice.id, bob.nick, burstA[i].text);
    if (burstB[i]) await compose(bob.page, bob.id, alice.nick, burstB[i].text);
  }
  const allIn = await settles(async () => {
    for (const t of burstA) if (!await whole(bob, alice.nick, t)) return false;
    for (const t of burstB) if (!await whole(alice, bob.nick, t)) return false;
    return true;
  }, 120000 + [...burstA, ...burstB].reduce((a, t) => a + t.n, 0) * LONG_MS_PER_CHAR);
  note(`burst of ${burstA.length}+${burstB.length} long messages took ${Date.now() - t0} ms`);
  if (!check('back-to-back long messages from both sides: every one arrives whole', allIn)) {
    await diag(alice, bob.nick); await diag(bob, alice.nick);
    for (const t of burstA) note('bob rows for ' + t.start + ': ' + await describe(bob, alice.nick, t));
    for (const t of burstB) note('alice rows for ' + t.start + ': ' + await describe(alice, bob.nick, t));
  }
  const order = await bob.page.evaluate(`(()=>{setActive(${q(bob.id)},${q(alice.nick)});const rows=[...document.querySelectorAll('#chat-area .msg-row')].map(r=>r.textContent);
    return ${q(burstA.map(t => t.start))}.map(s=>rows.findIndex(r=>r.includes(s)));})()`);
  check(`  … in the order they were sent (${q(order)})`, order.every((v, i) => v >= 0 && (i === 0 || v > order[i - 1])));
  const dropped = [alice, bob].some((a, i) => a.obs.events.slice(disc[i]).some(e => e.type === 'disconnected' ||
    /excess flood|flooding|max sendq|throttl/i.test(String(e.text || e.reason || e.message || ''))));
  check('  … nobody was disconnected or warned for flooding', !dropped &&
    await alice.page.evaluate(`!!networks.find(n=>n.config.id===${q(alice.id)})?.connected`) && await bob.page.evaluate(`!!networks.find(n=>n.config.id===${q(bob.id)})?.connected`));

  // ── reload: the long messages are still one row each, on both sides ──
  await reload(alice, bob.nick);
  await reload(bob, alice.nick);
  // A reload shows the newest 200 history lines; older ones come with "load older", as for a user.
  const older = async (acct, peer, t) => {
    for (let i = 0; i < 15; i++) {
      if (await whole(acct, peer, t)) return true;
      if ((await shownRows(acct, peer, t.start)).length) { await pause(3000); continue; }
      const more = await acct.page.evaluate(`(()=>{setActive(${q(acct.id)},${q(peer)});if(typeof loadOlderMessages!=='function')return false;loadOlderMessages();return true;})()`).catch(() => false);
      if (!more) return false;
      await pause(2500);
    }
    return whole(acct, peer, t);
  };
  const keep = sent.filter(s => s.t.n >= 1000 || s.t.kind !== 'ascii');
  for (const {from, to, t} of keep.reverse()) {
    const okTo = await settles(() => whole(to, from.nick, t), 15000) || await older(to, from.nick, t);
    const okFrom = await settles(() => whole(from, to.nick, t), 15000) || await older(from, to.nick, t);
    if (!check(`after a reload: ${t.n}-char ${t.kind} message ${from === alice ? 'alice → bob' : 'bob → alice'} is one whole row on both sides`, okTo && okFrom))
      note(`rows: to ${await describe(to, from.nick, t)} from ${await describe(from, to.nick, t)}`);
  }

  // ── (3) shared-key channel, members on both servers, ordinary client watching ──
  const chan = '#lk' + stamp;
  await join(alice, chan); await join(bob, chan);
  plain.send('JOIN ' + chan);
  await waitFor(() => plain.lines.some(l => l.includes(' 366 ') && l.includes(chan)), 'ordinary client joined');
  alice.obs.send({type: 'send', conn_id: alice.id, raw: `MODE ${chan} +F off`});   // UnrealIRCd channel flood profile
  await alice.page.evaluate(`void handleEncryptCommand(['keygen'],${q(alice.id)},${q(chan)})`);
  await waitFor(() => alice.page.evaluate(`${promptOpen}&&document.getElementById('custom-prompt-msg').textContent.includes('Copy this key and share it')`), 'key share prompt');
  const words = await alice.page.evaluate(`${promptInput}.value`);
  await alice.page.evaluate("document.getElementById('custom-prompt-ok').click()");
  await compose(bob.page, bob.id, chan, '/encrypt add ' + words);
  await waitFor(() => bob.page.evaluate(`e2eTargetState(${q(chan)},{conn_id:${q(bob.id)}}).mode==='psk'`).catch(() => false), 'bob uses the shared key', 30000);
  const plainAt = plain.lines.length;
  for (const t of [makeText(1000), makeText(Math.max(...SIZES)), makeText(1000, 'emoji')]) {
    await compose(alice.page, alice.id, chan, t.text);
    const ok = await settles(() => whole(bob, chan, t), 90000 + t.n * LONG_MS_PER_CHAR);
    if (!check(`shared-key channel: bob (other server) reads alice's ${t.n}-char ${t.kind} message as one whole row`, ok)) note('bob rows: ' + await describe(bob, chan, t));
    check('  … alice sees her own as one row', await settles(() => whole(alice, chan, t), 20000));
    check('  … the ordinary client got only ciphertext', said(plain, alice.nick, chan, plainAt).length >= 1 &&
      !said(plain, alice.nick, chan, plainAt).some(x => x.includes(t.start) || x.includes(t.end)));
  }
  const back = makeText(1000);
  await compose(bob.page, bob.id, chan, back.text);
  check('shared-key channel: bob\'s long reply is one whole row at alice', await settles(() => whole(alice, chan, back), 90000 + back.n * LONG_MS_PER_CHAR));

  // ── (4) CryptIRC → ordinary client, not encrypted ──
  const prefixLen = (line) => Buffer.byteLength(line, 'utf8') + 2;   // the line as received, + CRLF
  const plainCase = async (target, t, label) => {
    const at = plain.lines.length;
    await compose(alice.page, alice.id, target, t.text);
    const got = () => said(plain, alice.nick, target, at);
    const norm = s => s.replace(/\s+/g, '');
    const arrived = await settles(() => norm(got().join('')).includes(norm(t.text)), 30000 + t.n * 10);
    if (arrived) {
      const lines = plain.lines.slice(at).filter(l => l.toLowerCase().startsWith(`:${alice.nick.toLowerCase()}!`) && / PRIVMSG /.test(l));
      const longest = Math.max(...lines.map(prefixLen));
      check(`plain ${label} ${t.n} chars (${t.kind}): the ordinary client got the whole text in ${lines.length} line(s), longest ${longest} bytes ≤ 512`, longest <= 512);
      check('  … no broken characters', !got().some(x => x.includes('�')));
      check('  … nothing encrypted or hidden in it', !got().some(x => /^\[e2e|^e2r1|\u0001(?!ACTION)/.test(x)));
      return true;
    }
    // Not delivered: it must be refused visibly (the draft kept or a line saying why), nothing sent.
    await pause(2000);
    const refused = await alice.page.evaluate(`document.getElementById('msg-input').value===${q(t.text)}`) ||
      await hasLine(alice, target, /too long|paste/i);
    check(`plain ${label} ${t.n} chars (${t.kind}): too long for ordinary IRC → refused visibly, nothing sent (${got().length} lines)`,
      refused && !got().some(x => x.includes(t.start)));
    await alice.page.evaluate("document.getElementById('msg-input').value=''");
    return false;
  };
  for (const n of SIZES) await plainCase(plain.nick, makeText(n), 'private');
  await plainCase(plain.nick, makeText(370, 'emoji'), 'private');
  await plainCase(plain.nick, makeText(1000, 'emoji'), 'private');
  await plainCase(plain.nick, makeText(600, 'links'), 'private');
  const pchan = '#lp' + stamp;
  await join(alice, pchan);
  plain.send('JOIN ' + pchan);
  await waitFor(() => plain.lines.some(l => l.includes(' 366 ') && l.includes(pchan)), 'ordinary client joined ' + pchan);
  await plainCase(pchan, makeText(1000), 'channel');
  await plainCase(pchan, makeText(1000, 'emoji'), 'channel');
  check('the ordinary client never received a CTCP or encryption setup line from a chat it was not part of',
    !plain.lines.some(l => / PRIVMSG [^ ]+ :\u0001CRYPTIRC/i.test(l)));
  noPageErrors();
});
