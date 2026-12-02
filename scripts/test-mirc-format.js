#!/usr/bin/env node
/**
 * Tests the mIRC formatting parser and nick highlighter by extracting the REAL
 * code out of static/app.js (never a retyped copy) and running it in a bare vm.
 *
 * Checks: (1) "\x0304,text" keeps the comma, (2) colours 16-98 use the standard
 * extended palette and 99 is "default", (3) \x1E strikethrough, \x11 monospace and
 * \x04 hex colours render (or are stripped) without leaking control characters,
 * with hex strictly validated, (4) escaping is unchanged, (5) the plain-text
 * stripper drops the same codes, (6) highlightNicks honours an explicit
 * conversation (split pane) instead of the active one.
 *
 * Run: node scripts/test-mirc-format.js
 */
const fs = require('fs');
const path = require('path');
const vm = require('vm');

const src = fs.readFileSync(path.join(__dirname, '..', 'static', 'app.js'), 'utf8');
function slice(startMark, endMark) {
  const a = src.indexOf(startMark), b = src.indexOf(endMark, a);
  if (a < 0 || b < 0) { console.error(`FAIL: could not locate ${startMark}`); process.exit(1); }
  return src.slice(a, b);
}
function fn(name) {
  const a = src.indexOf(`function ${name}(`);
  if (a < 0) { console.error(`FAIL: could not locate ${name}`); process.exit(1); }
  const b = src.indexOf('\n}\n', a);
  const one = src.indexOf('\n', a);
  // one-line functions end on their own line
  return src.slice(a, src.slice(a, one).trim().endsWith('}') ? one : b + 2);
}
const block = [
  slice('const MIRC_COLORS=', 'function renderText('),
  fn('_msgsPlain'), fn('highlightNicks'), fn('_outsideEntities'),
  fn('nickHash'), fn('stripPfx'), fn('_sameChan'),
].join('\n');

const sandbox = { Intl, String, Number, Math, Array, RegExp, Object };
vm.createContext(sandbox);
vm.runInContext(block + '\n;var active=null,networks=[];globalThis.__api={parseMircColors,_msgsPlain,highlightNicks,MIRC_COLORS,MIRC_COLORS_99,' +
  'setState:(a,n)=>{active=a;networks=n;}};', sandbox, { filename: 'app.js-extract' });
const api = sandbox.__api;

let pass = 0, fail = 0;
const ok = (name, cond, detail) => {
  if (cond) pass++; else { fail++; console.log(`  FAIL ${name}${detail ? ' — ' + detail : ''}`); }
};
const P = s => api.parseMircColors(s);
const text = html => html.replace(/<[^>]*>/g, '');
const noCtl = (name, html) => ok(name + ' (no control chars)', !/[\x00-\x08\x0b-\x1f]/.test(html), JSON.stringify(html));

// 1. comma handling
ok('comma kept after fg with no bg digits', text(P('\x0304,text')) === ',text', P('\x0304,text'));
ok('comma colours with fg red', P('\x0304,x').includes('color:#ff0000'));
ok('fg,bg still parsed', /color:#ff0000;background:#00007f/.test(P('\x0304,02hi')) && text(P('\x0304,02hi')) === 'hi');
ok('fg,bg single digit bg', text(P('\x034,2hi')) === 'hi' && P('\x034,2hi').includes('background:#00007f'));
ok('bare \\x03 keeps comma', text(P('a\x03,b')) === 'a,b');
ok('"\\x0304,,x" keeps both commas', text(P('\x0304,,x')) === ',,x');

// 2. extended palette
ok('palette has 99 entries', api.MIRC_COLORS_99.length === 99);
ok('base 16 unchanged', api.MIRC_COLORS.length === 16 && api.MIRC_COLORS_99[4] === '#ff0000');
ok('16 = #470000', P('\x0316x').includes('color:#470000'));
ok('52 = #ff0000', P('\x0352x').includes('color:#ff0000'));
ok('59 = #008cff', P('\x0359x').includes('color:#008cff'));
ok('88 = #000000', P('\x0388x').includes('color:#000000'));
ok('98 = #ffffff', P('\x0398x').includes('color:#ffffff'));
ok('20 is not mod-16 (#004700, not #ff0000)', P('\x0320x').includes('color:#004700'));
ok('99 = default (no colour)', !/color:/.test(P('\x0399x')) && text(P('\x0399x')) === 'x');
ok('bg 75 extended', P('\x0301,75x').includes('background:#ff59bc'));
ok('bg 99 = default', !/background/.test(P('\x0301,99x')) && P('\x0301,99x').includes('color:#000'));
ok('every palette entry is a strict hex colour', api.MIRC_COLORS_99.every(c => /^#[0-9a-f]{3}([0-9a-f]{3})?$/.test(c)));

// 3. new control codes
let h = P('a\x1Estrike\x1Eb');
ok('strikethrough rendered', h.includes('text-decoration:line-through') && text(h) === 'astrikeb', h); noCtl('strike', h);
h = P('\x1F\x1Ebu');
ok('underline + strike combine', h.includes('text-decoration:underline line-through'), h);
h = P('a\x11mono\x11b');
ok('monospace rendered', /font-family:var\(--mono,monospace\)/.test(h) && text(h) === 'amonob', h); noCtl('mono', h);
h = P('\x04FF8000orange');
ok('hex fg rendered', h.includes('color:#ff8000') && text(h) === 'orange', h); noCtl('hex fg', h);
h = P('\x04ff8000,00ff00x');
ok('hex fg,bg rendered', h.includes('color:#ff8000;background:#00ff00') && text(h) === 'x', h);
h = P('\x04ff8000,zz');
ok('hex bad bg keeps comma', text(h) === ',zz' && h.includes('color:#ff8000') && !/background/.test(h), h);
h = P('\x04ff80zzx');
ok('invalid hex is not consumed or styled', text(h) === 'ff80zzx' && !/style=/.test(h), h); noCtl('bad hex', h);
h = P('\x04"><img>x');
ok('hex injection escaped, not styled', !/<img/.test(h) && text(h).startsWith('&quot;&gt;&lt;img&gt;') && !/style=/.test(h), h);
h = P('\x04ff0000red\x04plain');
ok('bare \\x04 resets colour', text(h) === 'redplain' && !/<span[^>]*>p/.test(h), h);
h = P('\x1E\x11\x04abcdefx\x0Fy');
ok('\\x0F resets strike/mono/hex', /^<span[^>]*>x<\/span>y$/.test(h), h);
h = P('\x04aabbcc,112233\x16r');
ok('reverse swaps hex colours', h.includes('color:#112233;background:#aabbcc'), h);
h = P('\x1E\x11\x04');
ok('lone codes strip cleanly', h === '', JSON.stringify(h));

// 4. escaping unchanged
ok('escapes specials', P(`<a href="x">'&`) === '&lt;a href=&quot;x&quot;&gt;&#39;&amp;');
ok('escapes inside styled span', P('\x0304<b>') === '<span style="color:#ff0000">&lt;</span><span style="color:#ff0000">b</span><span style="color:#ff0000">&gt;</span>');
ok('combining char after quote escaped', !P('"́').includes('"'));

// 5. plain-text stripper
ok('_msgsPlain keeps comma', api._msgsPlain('\x0304,text') === ',text');
ok('_msgsPlain strips fg,bg', api._msgsPlain('\x0304,12hi') === 'hi');
ok('_msgsPlain strips new codes', api._msgsPlain('\x1Es\x1E \x11m\x11 \x04ff0000,00ff00h\x04') === 's m h');

// 6. highlightNicks follows the given conversation
const nets = [
  { config: { id: 'A' }, channels: [{ name: '#a', names: ['@alice'] }] },
  { config: { id: 'B' }, channels: [{ name: '#b', names: ['@bobby'] }] },
];
api.setState({ conn_id: 'A', target: '#a' }, nets);
ok('default uses active conversation', api.highlightNicks('alice bobby').includes('data-nick="alice"') && !api.highlightNicks('alice bobby').includes('data-nick="bobby"'));
const hb = api.highlightNicks('alice bobby', { conn_id: 'B', target: '#b' });
ok('explicit conversation wins over active', hb.includes('data-nick="bobby"') && !hb.includes('data-nick="alice"'), hb);

console.log(`mirc-format: ${pass} passed, ${fail} failed`);
process.exit(fail ? 1 : 0);
