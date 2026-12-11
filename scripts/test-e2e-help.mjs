// Help menu: the command reference in static/app.js (HELP_COMMANDS) is the one source
// for the Help panel, "/help", "/help <command>" and the "/" autocomplete.
//   (a) every command the slash-command switch in handleInput accepts, and every /encrypt
//       subcommand e2e.js accepts, is in the help data (a new command cannot ship without it)
//   (b) search finds commands by alias and by description, ignores case and a leading "/"
//   (c) "/help <command>" prints from the same data
//   (d) the panel builds its DOM without innerHTML, and "Type /cmd" only fills the composer
// No servers and no browser: the help block is cut out of app.js and run in a node vm.
// Usage: node scripts/test-e2e-help.mjs [path/to/app.js] [path/to/e2e.js]
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import vm from 'node:vm';

const app = readFileSync(process.argv[2] || new URL('../static/app.js', import.meta.url), 'utf8');
const e2e = readFileSync(process.argv[3] || new URL('../static/e2e.js', import.meta.url), 'utf8');

// The body of a function's `switch(<expr>){…}`, by brace matching from its opening brace.
function switchBody(src, fnHead, switchHead) {
  const f = src.indexOf(fnHead);
  assert.notEqual(f, -1, fnHead + ' is in the source');
  const s = src.indexOf(switchHead, f);
  assert.notEqual(s, -1, switchHead + ' is in ' + fnHead);
  const open = src.indexOf('{', s);
  // Braces inside strings and comments don't count (an unbalanced "{" in a message text
  // would otherwise end the switch early and hide every command after it).
  let depth = 0, i = open;
  for (; i < src.length; i++) {
    const ch = src[i];
    if (ch === '/' && src[i + 1] === '/') { i = src.indexOf('\n', i); if (i < 0) break; continue; }
    if (ch === '/' && src[i + 1] === '*') { i = src.indexOf('*/', i + 2) + 1; continue; }
    if (ch === "'" || ch === '"' || ch === '`') {
      for (i++; i < src.length && src[i] !== ch; i++) if (src[i] === '\\') i++;
      continue;
    }
    if (ch === '{') depth++;
    else if (ch === '}' && --depth === 0) break;
  }
  return src.slice(open, i);
}
// Labels in any quote style: case 'X':, case "X":, case `X`:
const caseLabels = body => [...body.matchAll(/case\s+(['"`])([^'"`]+)\1\s*:/g)].map(m => m[2]);

const DISPATCH = caseLabels(switchBody(app, 'async function handleInput(', 'switch(cmd){')).map(c => c.toLowerCase());
const ENCRYPT = caseLabels(switchBody(e2e, 'async function _e2eRunEncryptCommand(', 'switch(sub) {'));

// ── The help block, cut out of app.js and run with stubs ─────────────────────────────
const BEGIN = '// ─── Help: command reference', END = '// ─── Help: end';
const a = app.indexOf(BEGIN), b = app.indexOf(END);
assert.ok(a > 0 && b > a, 'the help block is marked in app.js');
const HELP_SRC = app.slice(a, b);

// A minimal DOM: enough for createElement/textContent/dataset/append and querySelector by id.
class El {
  constructor(tag) { this.tagName = tag.toUpperCase(); this.children = []; this.dataset = {}; this.className = ''; this._text = ''; this.attrs = {}; this.value = ''; }
  set textContent(t) { this.children = []; this._text = String(t); }
  get textContent() { return this._text + this.children.map(c => typeof c === 'string' ? c : c.textContent).join(''); }
  set innerHTML(_) { throw new Error('innerHTML used in the help panel'); }
  appendChild(c) { this.children.push(c); return c; }
  append(...cs) { for (const c of cs) this.children.push(c); }
  replaceChildren(...cs) { this.children = cs; this._text = ''; }
  setAttribute(k, v) { this.attrs[k] = String(v); }
  getAttribute(k) { return this.attrs[k] ?? null; }
  focus() {}
  setSelectionRange() {}
  get classList() { const el = this; return { add(c) { el._cls = (el._cls || new Set()).add(c); }, remove(c) { el._cls?.delete(c); }, contains(c) { return !!el._cls?.has(c); } }; }
  all() { const out = []; const walk = e => { for (const c of e.children) if (typeof c !== 'string') { out.push(c); walk(c); } }; walk(this); return out; }
}
function makeCtx() {
  const ids = { 'help-body': new El('div'), 'help-search': new El('input'), 'help-overlay': new El('div'), 'msg-input': new El('textarea'), 'help-ver-pill': new El('span') };
  const sent = [], sys = [], composer = [];
  const ctx = vm.createContext({
    console, setTimeout: () => 0,
    document: {
      createElement: t => new El(t),
      getElementById: id => ids[id] || null,
      querySelector: () => null, querySelectorAll: () => [],
      addEventListener: () => {},
    },
    window: { matchMedia: () => ({ matches: false }) },
    isMobileView: () => false,
    _overlayStack: [], _overlayOpen: () => {}, _overlayClose: () => {},
    _verLabel: () => 'v0', CRYPTIRC_VERSION: '0',
    sysMsg: (conn, target, text, kind) => sys.push(text),
    wsend: m => { sent.push(m); return true; },
    handleInput: () => { throw new Error('help must never send'); },
    _setComposerText: (input, text) => { input.value = text; composer.push(text); },
    bindControls: (root, handlers) => {
      for (const [event, actions] of Object.entries(handlers)) for (const el of root.all())
        if (el.dataset['cryptirc' + event[0].toUpperCase() + event.slice(1)] in actions) el['on' + event] = actions[el.dataset['cryptirc' + event[0].toUpperCase() + event.slice(1)]];
    },
  });
  vm.runInContext(HELP_SRC + '\n;globalThis.__help={HELP_COMMANDS,HELP_CATEGORIES,HELP_MOST_USED,helpSearch,helpFind,helpLines,helpSyntax,helpSlashCommands,showHelp,showHelpPanel,helpUseCommand,_helpShowDetail};', ctx);
  return { ctx, h: ctx.__help, ids, sent, sys, composer };
}
const { h } = makeCtx();
const typeable = new Set(h.HELP_COMMANDS.filter(c => !c.parent).flatMap(c => [c.name, ...c.aliases]));

test('(a) every command the dispatcher handles is in the help data', () => {
  assert.ok(DISPATCH.length > 150, `found the command switch (${DISPATCH.length} labels)`);
  const missing = DISPATCH.filter(c => !typeable.has(c));
  assert.deepEqual(missing, [], 'commands without help: ' + missing.join(' '));
  // …and help lists nothing the switch does not accept (no invented commands)
  const extra = [...typeable].filter(c => !DISPATCH.includes(c));
  assert.deepEqual(extra, [], 'help lists commands the client does not handle: ' + extra.join(' '));
});

test('(a) every /encrypt subcommand e2e.js handles is in the help data', () => {
  assert.ok(ENCRYPT.length > 25, `found the /encrypt switch (${ENCRYPT.length} labels)`);
  const enc = h.helpFind('encrypt');
  assert.ok(enc && enc.aliases.includes('e2e'), '/encrypt and its alias /e2e');
  const subs = new Set(h.HELP_COMMANDS.filter(c => c.parent === 'encrypt').flatMap(c => [c.sub, ...c.aliases]));
  const missing = ENCRYPT.filter(s => !subs.has(s));
  assert.deepEqual(missing, [], '/encrypt subcommands without help: ' + missing.join(' '));
  const extra = [...subs].filter(s => !ENCRYPT.includes(s));
  assert.deepEqual(extra, [], 'help lists /encrypt subcommands e2e.js does not handle: ' + extra.join(' '));
  for (const s of ['on', 'start', 'fp', 'rekey']) assert.ok(h.helpFind('encrypt ' + s) && h.helpFind('e2e ' + s), 'encrypt ' + s);
});

test('the help data is well formed', () => {
  const cats = new Set(h.HELP_CATEGORIES.map(c => c.id));
  const seen = new Set();
  for (const c of h.HELP_COMMANDS) {
    assert.ok(cats.has(c.cat), c.name + ' has a known category');
    assert.equal(typeof c.desc, 'string'); assert.ok(c.desc.length > 2 && !c.desc.includes('\n'), c.name + ' has a one-line description');
    assert.equal(typeof c.args, 'string', c.name + ' declares its arguments ("" for none)');
    for (const n of (c.parent ? [c.name, ...c.aliases.map(x => c.parent + ' ' + x)] : [c.name, ...c.aliases])) {
      assert.ok(!seen.has(n), 'one entry per name: ' + n); seen.add(n);
    }
    for (const e of c.examples || []) assert.ok(e.startsWith('/' + (c.parent || c.name)) || c.aliases.some(x => e.startsWith('/' + x)), c.name + ' example ' + e);
  }
  for (const cat of h.HELP_CATEGORIES) assert.ok(h.HELP_COMMANDS.some(c => c.cat === cat.id), cat.title + ' is not empty');
  const top = h.HELP_MOST_USED.map(c => c.name);
  assert.ok(top.length >= 12 && top.length <= 16, 'Most used has 12–16 commands');
  for (const n of ['join', 'part', 'msg', 'me', 'nick', 'query', 'whois', 'topic', 'away', 'encrypt on', 'encrypt off', 'encrypt verify', 'ignore', 'clear'])
    assert.ok(top.includes(n), 'Most used has ' + n);
});

test('(b) search: aliases, descriptions, case and a leading slash', () => {
  const first = q => h.helpSearch(q)[0]?.name;
  const names = q => [...h.helpSearch(q).map(c => c.name)];
  assert.equal(first('kick'), 'kick');
  assert.equal(first('KICK'), 'kick', 'case-insensitive');
  assert.equal(first('/kick'), 'kick', 'leading / ignored');
  assert.equal(first('  /Kick '), 'kick');
  assert.ok(names('kick').includes('kickban') && names('kick').includes('kickall'));
  // by alias
  assert.equal(first('privmsg'), 'msg');
  assert.equal(first('/kb'), 'kickban');
  assert.equal(first('leave'), 'part');
  assert.equal(first('e2e'), 'encrypt');
  assert.equal(first('fp'), 'encrypt fingerprint');
  assert.equal(first('/e2e start'), 'encrypt on');
  // by description and category words
  assert.ok(names('trout').includes('slap'), 'description');
  assert.ok(names('safety phrase').includes('encrypt verify'), 'description, two words');
  assert.ok(names('private message').includes('msg'));
  assert.ok(names('dm').includes('msg') && names('dm').includes('query'), 'keywords');
  assert.ok(names('moderation').includes('ban'), 'category title');
  assert.ok(names('nickserv').includes('identify'));
  // no results, and an empty query is the default view (no results list)
  assert.deepEqual(names('zzzqqq'), []);
  assert.deepEqual(names(''), []);
  assert.deepEqual(names('/'), []);
});

test('(c) /help and /help <command> print from the same data', () => {
  const { h, sys } = makeCtx();
  h.showHelp('net', '#c', 'KICK');
  const kick = h.helpFind('kick');
  assert.equal(sys[0], h.helpSyntax(kick) + ' — ' + kick.desc);
  sys.length = 0;
  h.showHelp('net', '#c', '/kb');
  assert.equal(sys[0], '/kickban <nick> [reason] — ' + h.helpFind('kickban').desc, 'by alias');
  assert.ok(sys.some(l => l.includes('Also: /kb')));
  sys.length = 0;
  h.showHelp('net', '#c', 'encrypt verify');
  assert.ok(sys[0].startsWith('/encrypt verify [nick] — ' + h.helpFind('encrypt verify').desc));
  sys.length = 0;
  h.showHelp('net', '#c', 'encrypt');
  for (const s of h.HELP_COMMANDS.filter(c => c.parent === 'encrypt')) assert.ok(sys.some(l => l.includes(h.helpSyntax(s) + ' — ' + s.desc)), s.name);
  sys.length = 0;
  h.showHelp('net', '#c', 'kic');
  assert.match(sys[0], /^No command \/kic\. Did you mean: \/kick, /);
  sys.length = 0;
  h.showHelp('net', '#c', 'zzzqqq');
  assert.equal(sys[0], 'No help for /zzzqqq. Type /help to list every command.');
  sys.length = 0;
  h.showHelp('net', '#c', '');
  assert.ok(sys.some(l => l.startsWith('Most used: ' + h.HELP_MOST_USED.map(c => '/' + c.name).join('  '))));
  for (const c of h.HELP_COMMANDS.filter(x => !x.parent)) assert.ok(sys.some(l => l.includes('/' + c.name + ' ') || l.endsWith('/' + c.name)), '/help lists /' + c.name);
  // the dispatcher passes everything after /help, so "/help encrypt on" works
  assert.match(app, /case 'HELP':\s*showHelp\(conn_id, target, args\.filter\(Boolean\)\.join\(' '\)\)/);
  // the "/" autocomplete reads the same list
  const slash = h.helpSlashCommands();
  assert.equal(slash[0].cmd, h.HELP_MOST_USED[0].name);
  assert.equal(new Set(slash.map(s => s.cmd)).size, h.HELP_COMMANDS.filter(c => !c.parent).length);
  assert.match(app, /CMDS=helpSlashCommands\(\)/);
});

test('(d) the panel uses textContent, escapes input, and "Type /cmd" never sends', () => {
  const { h, ids, sent, composer } = makeCtx();
  h.showHelpPanel();
  const body = ids['help-body'];
  const text = body.textContent;
  assert.ok(text.includes('Most used') && text.includes('All commands') && text.includes('Keyboard shortcuts') && text.includes('Features'));
  for (const cat of h.HELP_CATEGORIES) assert.ok(text.includes(cat.title), cat.title);
  assert.ok(body.all().some(e => e.dataset.helpId === 'kick' && typeof e.onclick === 'function'), 'rows open their detail');
  // detail view and the composer button
  h._helpShowDetail('kick');
  const use = ids['help-body'].all().find(e => e.dataset.cryptircClick === 'helpUseCommand');
  assert.ok(use, 'detail view offers the composer button');
  assert.equal(typeof use.onclick, 'function', 'bound through bindControls');
  use.onclick.call(use);
  assert.deepEqual(composer, ['/kick ']);
  assert.equal(ids['msg-input'].value, '/kick ');
  assert.deepEqual(sent, [], 'nothing was sent');
});
test('(d) search results in the panel; a hostile query renders as text', () => {
  const env = makeCtx();
  env.h.showHelpPanel();
  env.ids['help-search'].value = '<img src=x onerror=alert(1)>';
  vm.runInContext('helpSearchInput()', env.ctx);
  const t = env.ids['help-body'].textContent;
  assert.ok(t.includes('No commands match “<img src=x onerror=alert(1)>”'), 'shown literally');
  env.ids['help-search'].value = '/KICK';
  vm.runInContext('helpSearchInput()', env.ctx);
  assert.ok(env.ids['help-body'].all().some(e => e.dataset.helpId === 'kick'), 'results list the command');
  assert.ok(env.ids['help-body'].textContent.includes('/kick <nick> [reason]'), 'with its syntax');
});

test('audit fixes: a prefix never runs a command, dialogs keep Escape, a draft is kept, Enter needs a query', () => {
  // "/c" + Enter used to run the first suggestion (/clear deletes the chat's saved history).
  assert.match(app, /if\(e\.key==='Enter' && argless && q\.trim\(\)===picked\.cmd\)\{/);
  // A confirm or text prompt shown over Help gets Escape first.
  assert.match(app, /if\(\(typeof _confirmDialogs!=='undefined'&&_confirmDialogs\.length\)\|\|document\.getElementById\('custom-prompt-overlay'\)\?\.classList\.contains\('open'\)\) return;/);
  // "Type /cmd" keeps a draft that is already in the message box.
  const use = app.slice(app.indexOf('function helpUseCommand('), app.indexOf('function _helpTouch('));
  assert.match(use, /const draft=String\(inp\.value\|\|''\);/);
  assert.match(use, /_setComposerText\(inp,'\/'\+c\.name\+' '\+\(draft\.trim\(\)\?draft\.replace\(\/\^\\s\+\/,''\):''\)\);/);
  assert.doesNotMatch(use, /handleInput|wsend|sendMessage/, 'never sends');
  // Enter in the search box opens the first result only for a query, never while composing.
  assert.match(app, /function helpSearchKey\(event\)\{\n\s+if\(event\.key==='Enter'&&!event\.isComposing&&event\.keyCode!==229&&_helpNorm\(event\.target\?\.value\|\|''\)\)\{/);
  // "/help /" is "/help".
  assert.match(app, /if \(specific && !_helpNorm\(specific\)\) specific = '';/);
});
