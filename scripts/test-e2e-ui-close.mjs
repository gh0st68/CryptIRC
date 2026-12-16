// UI chrome: every menu, sheet and panel has a ✕ that runs its own close path, and the
// sidebar footer keeps its three buttons and their actions.
//   (a) every .modal-overlay and every other overlay / panel in static/index.html has a close
//       control wired to that panel's close function (the same one as its Cancel / Done /
//       Close button), apart from the listed exceptions; the dialogs built in app.js and
//       e2e.js that got a ✕ run their existing close function from it.
//   (b) #sidebar-footer holds + Server, Settings and Logout with their original click
//       actions, each with an icon and a label, and the Settings news dot still works.
// No servers and no browser: the files are read as text, and the real dialog functions of
// static/app.js are cut out of the file and run in a node vm against a small DOM stand-in.
// Usage: node scripts/test-e2e-ui-close.mjs [path/to/static]
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import vm from 'node:vm';

const dir = process.argv[2] ? process.argv[2].replace(/\/$/, '') + '/' : new URL('../static/', import.meta.url);
const read = f => readFileSync(typeof dir === 'string' ? dir + f : new URL(f, dir), 'utf8');
const html = read('index.html'), app = read('app.js'), e2e = read('e2e.js'), controls = read('page-controls.js');
const tick = () => new Promise(resolve => setTimeout(resolve, 0));
async function settle(n = 20) { for (let i = 0; i < n; i++) await tick(); }

// ── Cutting code out of the files ─────────────────────────────────────────────────────
// A top-level function (starts in column 0, ends with a "}" in column 0).
function fn(name, src = app) {
  const m = new RegExp('^(?:async )?function ' + name.replace(/\$/g, '\\$') + '\\(', 'm').exec(src);
  assert.ok(m, `function ${name} exists`);
  const eol = src.indexOf('\n', m.index), line = src.slice(m.index, eol);
  let depth = 0;
  for (const c of line) depth += c === '{' ? 1 : c === '}' ? -1 : 0;
  if (depth === 0 && line.trimEnd().endsWith('}')) return line;
  return src.slice(m.index, src.indexOf('\n}\n', m.index) + 2);
}
// The outer HTML of the element whose start tag carries id="<id>" (balanced on its tag name).
function element(id) {
  const at = html.indexOf(`id="${id}"`);
  assert.ok(at >= 0, `#${id} is in index.html`);
  const start = html.lastIndexOf('<', at);
  const tag = /^<([a-z]+)/.exec(html.slice(start))[1];
  const re = new RegExp(`<${tag}\\b|</${tag}>`, 'g');
  re.lastIndex = start;
  let depth = 0, m;
  while ((m = re.exec(html))) {
    depth += m[0].startsWith('</') ? -1 : 1;
    if (depth === 0) return html.slice(start, m.index + m[0].length);
  }
  assert.fail(`#${id} is closed`);
}
// The start tags of every <button> in a piece of markup, as attribute maps.
function buttons(markup) {
  return [...markup.matchAll(/<button\b([^>]*)>/g)].map(m => {
    const attrs = {};
    for (const a of m[1].matchAll(/([\w-]+)(?:="([^"]*)")?/g)) attrs[a[1]] = a[2] ?? '';
    return attrs;
  });
}
// The page-controls click action `name` runs the app function `target` (and only that).
function actionRuns(name, target) {
  const m = new RegExp(`^\\s*${name}: (.*),$`, 'm').exec(controls);
  assert.ok(m, `page-controls has a click action ${name}`);
  return m[1].replace(/\s/g, '').includes(`${target}(`);
}
const hasClass = (b, c) => (b.class || '').split(/\s+/).includes(c);

// ═════════════════════════════════════════════════════════════════════════════════════
// (a) The panels in index.html
// ═════════════════════════════════════════════════════════════════════════════════════

// id → the click action of its ✕ (and of the Cancel / Done / Close button it mirrors).
const STATIC_CLOSE = {
  'modal-overlay': { action: 'closeModal', mirrors: 'Cancel' },            // Add Network
  'notif-modal': { action: 'closeNotifModal', mirrors: 'Done' },
  'cert-modal-overlay': { action: 'closeCertModal', mirrors: 'Close' },
  'encrypt-overlay': { action: 'closeEncryptPanel' },
  'appearance-overlay': { action: 'closeAppearanceModal' },
  'theme-editor-overlay': { action: 'closeThemeEditor', fnName: 'requestCloseThemeEditor' },   // asks first when there are unsaved changes
  'newmsg-overlay': { action: 'closeNewMessageModal' },
  'links-overlay': { action: 'closeLinksOverlay' },
  'monitor-overlay': { action: 'closeMonitorPanel' },
  'news-overlay': { action: 'closeNewsPanel' },
  'bot-overlay': { action: 'closeBotPanel' },
  'admin-overlay': { action: 'closeAdminPanel' },
  'caps-overlay': { action: 'closeCapsPanel' },
  'security-overlay': { action: 'closeSecurityPanel' },
  'chanstats-overlay': { action: 'closeStatsPanel' },
  'sessions-overlay': { action: 'closeSessionsPanel' },
  'uploads-overlay': { action: 'closeUploadsPanel' },
  'oper-overlay': { action: 'closeOperPanel' },
  'mentions-panel': { action: 'closeMentionsPanelTrue', fnName: 'closeMentionsPanel' },
  'search-panel': { action: 'closeSearchPanel' },
  'chanlist-box': { action: 'closeChanList' },
  'translation-panel': { action: 'closeDialog', fnName: 'close' },
};
// ✕ buttons in index.html that app.js wires when the dialog opens (to its Cancel path).
const STATIC_JS_CLOSE = { 'upload-confirm-overlay': 'upc-close', 'custom-prompt-overlay': 'custom-prompt-close' };
// Overlays without a ✕, on purpose.
const STATIC_EXCEPTIONS = {
  'vault-overlay': 'vault unlock / create and the device lock: must be answered (a "Later" button appears when unlocking can wait)',
  'help-overlay': 'the Help panel is rebuilt separately and already has its own ✕',
  'drop-overlay': 'drag-and-drop hint, not a dialog',
  'anim-overlay': 'theme animation layer, not a dialog',
  'chanmodes-overlay': 'empty container; app.js renders its header with the ✕ (#cm-close-btn)',
  'stats-overlay': 'legacy container, nothing opens it',
};

test('(a) every .modal-overlay in index.html has a ✕ that runs the same close function as its Cancel / Done / Close', () => {
  const ids = [...html.matchAll(/<div class="modal-overlay" id="([^"]+)"/g)].map(m => m[1]);
  assert.deepEqual(ids.sort(), ['cert-modal-overlay', 'modal-overlay', 'notif-modal']);
  for (const id of ids) {
    const { action, mirrors } = STATIC_CLOSE[id];
    const all = buttons(element(id));
    const x = all.filter(b => hasClass(b, 'ui-close'));
    assert.equal(x.length, 1, `#${id} has one ✕`);
    assert.equal(x[0]['aria-label'], 'Close', `#${id}: the ✕ is labelled`);
    assert.equal(x[0].type, 'button');
    assert.equal(x[0]['data-cryptirc-click'], action, `#${id}: the ✕ runs ${action}`);
    // The dialog's own Cancel / Done / Close button runs the very same action.
    const text = new RegExp(`<button class="btn-cancel"[^>]*data-cryptirc-click="${action}"[^>]*>${mirrors}</button>`);
    assert.match(element(id), text, `#${id}: ✕ means exactly ${mirrors}`);
    assert.ok(actionRuns(action, action), `${action} is bound`);
    // It sits at the top of the sheet, before the title.
    const box = element(id);
    assert.ok(box.indexOf('ui-close') < box.indexOf('modal-title'), `#${id}: the ✕ is in the header`);
  }
});

test('(a) every other overlay and panel in index.html has a close control wired to its close function', () => {
  for (const [id, { action, fnName = action }] of Object.entries(STATIC_CLOSE)) {
    const markup = element(id);
    const close = buttons(markup).filter(b => b['data-cryptirc-click'] === action);
    assert.ok(close.length >= 1, `#${id} has a close button running ${action}`);
    assert.ok(close.some(b => b['aria-label']), `#${id}: the close button has an accessible name`);
    assert.ok(actionRuns(action, fnName), `${action} runs ${fnName}()`);
  }
  // The ✕ buttons app.js wires: there, and run the same path as Cancel.
  for (const [id, x] of Object.entries(STATIC_JS_CLOSE)) {
    const b = buttons(element(id)).find(b => b.id === x);
    assert.ok(b && hasClass(b, 'ui-close') && b['aria-label'] === 'Close', `#${id} has the ✕ #${x}`);
  }
  const upload = fn('confirmUploadPreview');
  assert.match(upload, /no\.onclick=\(\)=>_upcClose\(false\);/, 'upload Cancel runs _upcClose(false)');
  assert.match(upload, /getElementById\('upc-close'\);\s*if\(x\) x\.onclick=\(\)=>_upcClose\(false\);/, 'the upload ✕ runs _upcClose(false) too');
  // Every overlay in the page is either checked above or a listed exception.
  const seen = [...html.matchAll(/id="([\w-]+-(?:overlay|modal))"/g)].map(m => m[1]);
  for (const id of seen) {
    assert.ok(id in STATIC_CLOSE || id in STATIC_JS_CLOSE || id in STATIC_EXCEPTIONS, `#${id} is classified (add a ✕ or list it as an exception)`);
  }
  for (const id of Object.keys(STATIC_EXCEPTIONS)) assert.ok(html.includes(`id="${id}"`), `exception #${id} still exists`);
});

test('(a) no old-style ✕ spans are left (the rebuilt Help panel has a real close button too)', () => {
  const spans = [...html.matchAll(/<span[^>]*data-cryptirc-click="(close\w+)"[^>]*>\s*(?:✕|&#10005;|&times;|×)\s*<\/span>/g)].map(m => m[1]);
  assert.deepEqual(spans, []);
  assert.match(html, /<button type="button" class="help-close" data-cryptirc-click="closeHelpPanel" aria-label="Close help"/);
  assert.doesNotMatch(app, /<span[^>]*class="(?:notepad|paste|profile|pwsafe|admin-detail)-close"/);
  assert.doesNotMatch(app, /<span data-ov-close/);
  assert.doesNotMatch(app, /<span id="mc-x"/);
  // The shared style: one class, an accessible 44px target on touch screens.
  assert.match(html, /\.ui-close \{[^}]*width:36px; height:36px;/);
  assert.match(html, /@media \(max-width:768px\), \(pointer:coarse\) \{\s*\.ui-close \{ width:44px; height:44px; min-width:44px; min-height:44px;/);
  assert.match(html, /\.ui-close\[hidden\] \{ display:none; \}/);
  assert.match(html, /\.modal-box > \.ui-close \{ float:right; position:sticky; top:0;/, 'the sheet ✕ stays visible while the sheet scrolls');
});

// ── The dialogs built in app.js / e2e.js ─────────────────────────────────────────────
// A small DOM stand-in, enough for customConfirm / customAlert / customPrompt.
function dom(ids = {}) {
  const listeners = [];
  const el = (tag = 'div') => ({
    tagName: tag.toUpperCase(), style: {}, children: [], attrs: {}, textContent: '', className: '', onclick: null, hidden: false,
    classList: { set: new Set(), add(...c) { c.forEach(x => this.set.add(x)); }, remove(...c) { c.forEach(x => this.set.delete(x)); }, contains(c) { return this.set.has(c); } },
    appendChild(c) { this.children.push(c); return c; }, setAttribute(k, v) { this.attrs[k] = String(v); }, getAttribute(k) { return this.attrs[k] ?? null; },
    focus() { document.activeElement = this; }, select() {}, remove() { this.removed = true; },
  });
  const byId = Object.fromEntries(Object.entries(ids).map(([id, tag]) => [id, el(tag)]));
  const document = {
    activeElement: null, body: el('body'), createElement: el, getElementById: id => byId[id] || null,
    addEventListener: (type, f) => listeners.push([type, f]),
    removeEventListener: (type, f) => { const i = listeners.findIndex(l => l[0] === type && l[1] === f); if (i >= 0) listeners.splice(i, 1); },
  };
  return { document, byId, find: (node, cls) => node.children.find(c => c.className.split(' ').includes(cls)) };
}
const confirmCode = () => [/^const _confirmDialogs=.*$/m.exec(app)[0], fn('customConfirm'), fn('customAlert')].join('\n');

test('(a) customConfirm: ✕ = Cancel; none on an explicit "send in clear" approval; the buttons keep their order', async () => {
  const d = dom();
  const context = vm.createContext({ document: d.document, setTimeout, clearTimeout, Date });
  vm.runInContext(confirmCode(), context);
  let answer = 'open';
  context.customConfirm('Close all 3 conversations?', 'Close all', 'Cancel').then(v => { answer = v; });
  const ov = d.document.body.children.at(-1), box = ov.children[0];
  const row = box.children[1];
  assert.equal(row.children[0].textContent, 'Cancel');
  assert.equal(row.children[1].textContent, 'Close all');
  const x = d.find(box, 'ui-close');
  assert.ok(x, 'the question has a ✕');
  assert.equal(x.attrs['aria-label'], 'Close');
  assert.equal(box.children.at(-1), x, 'the ✕ comes after the buttons (their indexes are unchanged)');
  x.onclick();
  await settle();
  assert.equal(answer, false, 'the ✕ declines, exactly like Cancel');
  assert.ok(ov.removed);

  let approval = 'open';
  context.customConfirm('Send this in clear?', 'Send', 'Cancel', true).then(v => { approval = v; });
  const box2 = d.document.body.children.at(-1).children[0];
  assert.equal(d.find(box2, 'ui-close'), undefined, 'an explicit approval has no ✕: both buttons are deliberate choices');
  box2.children[1].children[0].onclick();
  await settle();
  assert.equal(approval, false);
});

test('(a) customAlert: ✕ dismisses it like OK', async () => {
  const d = dom();
  const context = vm.createContext({ document: d.document, setTimeout, clearTimeout, Date });
  vm.runInContext(confirmCode(), context);
  let done = false;
  context.customAlert('Saved.').then(() => { done = true; });
  const ov = d.document.body.children.at(-1), x = d.find(ov.children[0], 'ui-close');
  assert.ok(x && x.attrs['aria-label'] === 'Close');
  x.onclick();
  await settle();
  assert.ok(done && ov.removed);
  assert.equal(vm.runInContext('_confirmDialogs.length', context), 0);
});

test('(a) customPrompt: ✕ = Cancel when the button is a plain Cancel, hidden for a renamed choice', async () => {
  const d = dom({ 'custom-prompt-overlay': 'div', 'custom-prompt-msg': 'div', 'custom-prompt-input': 'input', 'custom-prompt-ok': 'button',
    'custom-prompt-cancel': 'button', 'custom-prompt-close': 'button', 'custom-prompt-box': 'div' });
  d.byId['custom-prompt-close'].hidden = true;
  const context = vm.createContext({ document: d.document, setTimeout, clearTimeout });
  vm.runInContext(['let _finishCustomPrompt=null;', fn('customPrompt')].join('\n'), context);
  const x = d.byId['custom-prompt-close'], ov = d.byId['custom-prompt-overlay'];
  let answer = 'open';
  context.customPrompt('Channel name:', '').then(v => { answer = v; });
  assert.equal(x.hidden, false, 'a plain prompt shows the ✕');
  assert.ok(ov.classList.contains('open'));
  x.onclick({});
  await settle();
  assert.equal(answer, null, 'the ✕ cancels');
  assert.ok(!ov.classList.contains('open'));
  assert.equal(x.hidden, true, 'and hides again');
  assert.equal(x.onclick, null);

  // "Ignore" with its own action (the E2E recovery setup): no ✕, that is a deliberate choice.
  let ignored = 0, second = 'open';
  context.customPrompt('Save this code', 'abc', false, true, 'Ignore', () => { ignored++; }).then(v => { second = v; });
  assert.equal(x.hidden, true, 'a renamed Cancel with its own action has no ✕');
  d.byId['custom-prompt-cancel'].onclick({});
  await settle();
  assert.equal(second, null);
  assert.equal(ignored, 1);
});

// The rest are checked in their source: the ✕ is the shared button and runs the function the
// panel already closes with (backdrop / Cancel / Escape), never a new path.
const DYNAMIC = [
  ['showNotepad', /class="ui-close notepad-close" aria-label="Close"/, /\.notepad-close'\)\.onclick=\(\)=>void requestCloseNotepad\(\);/],   // asks first when notes are not saved
  ['showPasteModal', /class="ui-close paste-close" aria-label="Close"/, /\.paste-close'\)\.onclick=\(\)=>ov\.remove\(\);/],
  ['showProfilePanel', /class="ui-close profile-close" aria-label="Close"/, /\.profile-close'\)\.onclick=\(\)=>closeProfilePanel\(\);/],
  ['showPasswordPanel', /class="ui-close pwsafe-close" aria-label="Close"/, /\.pwsafe-close'\)\.onclick=/],
  ['showUserDetail', /class="ui-close admin-detail-close" aria-label="Close"/, /\.admin-detail-close'\)\.onclick=\(\)=>closeUserDetail\(\);/],
  ['showIgnorePanel', /class="ui-close" data-ov-close aria-label="Close"/, /closest\('\[data-ov-close\]'\)\)\) close\(\);/],
  ['showPmProtectionPanel', /class="ui-close" data-ov-close aria-label="Close"/, /closest\('\[data-ov-close\]'\)\)\) close\(\);/],
  ['viewFullTopic', /class="ui-close ui-close-corner" aria-label="Close"/, /querySelector\('\.ui-close'\)\.onclick=e=>\{e\.stopPropagation\(\);ov\.remove\(\);\};/],
  ['monitorViewMsg', /class="ui-close ui-close-corner" aria-label="Close"/, /querySelector\('\.ui-close'\)\.onclick=ev=>\{ev\.stopPropagation\(\);ov\.remove\(\);\};/],
  ['showNickMenu', /hdrX\.className='ui-close'; hdrX\.setAttribute\('aria-label','Close'\);/, /hdrX\.onclick=ev=>\{ev\.stopPropagation\(\);closeNickMenu\(\);\};/],
  ['_renderMsgColorPop', /id="mc-x" class="ui-close" aria-label="Close"/, /#mc-x'\)\.onclick=closeMsgColorPop;/],
  // (Its one close path, _closeMircColorPicker, also puts focus back in the message box.)
  ['showMircColorPicker', /class="ui-close" aria-label="Close" data-cryptirc-click="closeMircColors"/, /closeMircColors:\(\)=>_closeMircColorPicker\(\),/],
];
test('(a) the dialogs built in app.js have a ✕ that runs their existing close function', () => {
  for (const [name, markup, wiring] of DYNAMIC) {
    const src = fn(name);
    assert.match(src, markup, `${name}: the shared ✕`);
    assert.match(src, wiring, `${name}: wired to its close path`);
  }
  // The other panels' backdrop runs that same function.
  assert.match(fn('showNotepad'), /ov\.onclick=e=>\{if\(e\.target===ov\)void requestCloseNotepad\(\);\}/);
  assert.match(fn('showNickMenu'), /overlay\.addEventListener\('click',\(\)=>\{if\(Date\.now\(\)-menu\._openedAt<400\)return;closeNickMenu\(\);\}\);/);
  assert.match(fn('showMircColorPicker'), /if\(!e\.target\.closest\('#mirc-color-picker'\)\)\{_closeMircColorPicker\(\);/);
});

test('(a) e2eShowFix: the ✕ is the same close() as "Got it", the backdrop and Escape', () => {
  const src = fn('e2eShowFix', e2e);
  assert.match(src, /const closeX = h\('button', 'ui-close'\);/);
  assert.match(src, /closeX\.setAttribute\('aria-label', 'Close'\);/);
  assert.match(src, /done\.onclick = close;\n\s*closeX\.onclick = close;/);
  assert.ok(src.indexOf('box.append(closeX)') < src.indexOf("'modal-title'"), 'the ✕ is in the header');
});

test('(a) the decisions that must be answered have no ✕ (listed exceptions)', () => {
  // The E2E identity / key-change dialog and the "this contact moved" question: every
  // button is a deliberate security choice.
  assert.doesNotMatch(fn('_e2eIdentityDialog', e2e), /ui-close/);
  assert.doesNotMatch(fn('_e2eMovedQuestion', e2e), /ui-close/);
  // The first-run "Turn on auto-encrypt?" question: Keep it off / Turn on.
  assert.doesNotMatch(fn('_e2eShowDmPolicyQuestion', e2e), /ui-close/);
  // The vault unlock / create screen (also the device lock).
  assert.doesNotMatch(element('vault-overlay'), /ui-close/);
});

// ═════════════════════════════════════════════════════════════════════════════════════
// (b) The sidebar footer
// ═════════════════════════════════════════════════════════════════════════════════════
test('(b) the sidebar footer has + Server, Settings and Logout with their original actions', () => {
  const footer = element('sidebar-footer');
  const all = buttons(footer).filter(b => hasClass(b, 'sidebar-btn'));
  assert.deepEqual(all.map(b => b['data-cryptirc-click']), ['showAddNetwork', 'toggleSettingsMenu', 'doLogout']);
  assert.equal(all[1].id, 'settings-gear-btn');
  assert.ok(all.every(b => b.type === 'button'));
  assert.ok(actionRuns('showAddNetwork', 'showAddNetwork'));
  assert.ok(actionRuns('toggleSettingsMenu', 'toggleSettingsMenu'));
  assert.ok(actionRuns('doLogout', 'doLogout'));
  // Each: one stroke icon and a label.
  const tiles = [...footer.matchAll(/<button type="button" class="sidebar-btn[^"]*"[^>]*>([\s\S]*?)<\/button>/g)].map(m => m[1]);
  assert.equal(tiles.length, 3);
  for (const t of tiles) {
    assert.match(t, /^<svg class="sidebar-btn-ico" viewBox="0 0 24 24" fill="none" stroke="currentColor"[^>]*aria-hidden="true"/);
    assert.match(t, /<span class="sidebar-btn-label">\w+<\/span>$/);
  }
  assert.deepEqual(tiles.map(t => /sidebar-btn-label">(\w+)</.exec(t)[1]), ['Server', 'Settings', 'Logout']);
  // The settings menu still opens from beside the gear.
  assert.match(footer, /<div class="sidebar-btn-wrap">\s*<button[^>]*id="settings-gear-btn"[\s\S]*?<div id="settings-menu" class="settings-menu">/);
  // Its stylesheet comment closes where it should (a stray "*/" inside it once swallowed the rule).
  const css = html.slice(html.indexOf('/* Sidebar footer:'), html.indexOf('#sidebar-footer {'));
  assert.equal(css.split('*/').length, 2, 'the comment before #sidebar-footer ends once');
  // Equal widths, safe area, a quiet Logout.
  assert.match(html, /#sidebar-footer \{\s*padding:8px 8px calc\(8px \+ var\(--sab\)\);[\s\S]*?grid-template-columns:repeat\(3,minmax\(0,1fr\)\);/);
  assert.match(html, /\.sidebar-btn\.sidebar-btn-logout:hover, \.sidebar-btn\.sidebar-btn-logout:active \{\s*color:var\(--error\);/);
});

test('(b) the Settings news dot is still added to the gear button and removed once read', () => {
  const made = [];
  const node = id => ({ id, kids: [], querySelector(sel) { return this.kids.find(k => '.' + k.className === sel) || null; },
    appendChild(c) { c.parent = this; this.kids.push(c); return c; } });
  const els = { 'settings-gear-btn': node('settings-gear-btn'), 'news-menu-btn': node('news-menu-btn') };
  const store = new Map();
  const context = vm.createContext({
    document: { getElementById: id => els[id] || null,
      createElement: () => { const e = { className: '', attrs: {}, style: {}, setAttribute(k, v) { this.attrs[k] = v; }, remove() { const p = this.parent; p.kids.splice(p.kids.indexOf(this), 1); } }; made.push(e); return e; } },
    localStorage: { getItem: k => store.get(k) ?? null, setItem: (k, v) => store.set(k, v) },
    _newsLatestId: () => 'post-7',
  });
  vm.runInContext(fn('_updateNewsDot'), context);
  context._updateNewsDot();
  const dot = els['settings-gear-btn'].querySelector('.news-dot');
  assert.ok(dot, 'the gear has the dot');
  assert.equal(dot.attrs['aria-hidden'], 'true');
  assert.deepEqual(dot.style, {}, 'styled by CSS (a badge on the icon), not inline');
  assert.ok(els['news-menu-btn'].querySelector('.news-dot'));
  store.set('cryptirc_news_seen', 'post-7');
  context._updateNewsDot();
  assert.equal(els['settings-gear-btn'].querySelector('.news-dot'), null, 'gone once read');
  assert.match(html, /\.news-dot \{ display:inline-block; width:7px; height:7px; border-radius:50%; background:#ff4d4f;/);
  assert.match(html, /\.sidebar-btn \.news-dot \{ position:absolute;/);
});

test('(a) the menus that had no ✕ have one, running their own close', () => {
  const wired = [
    ['sidebar-header', 'closeSidebarButton', 'closeSidebar'],            // the side menu (a drawer on phones)
    ['settings-menu', 'closeSettingsMenuButton', 'closeSettingsMenu'],
    ['nick-panel', 'closeNickPanelButton', 'closeNickPanelMobile'],      // the user list (phones)
    ['smart-paste-dialog', 'smartPasteCancel', 'smartPasteCancel'],      // ✕ = cancel: nothing is pasted
  ];
  for (const [id, action, fnName] of wired) {
    const x = buttons(element(id)).filter(b => hasClass(b, 'ui-close') && b['data-cryptirc-click'] === action);
    assert.equal(x.length, 1, `#${id} has a ✕ running ${action}`);
    assert.match(x[0]['aria-label'] || '', /^Close/, `#${id}: the ✕ is labelled`);
    if (action !== fnName) assert.ok(actionRuns(action, fnName), `${action} runs ${fnName}()`);
  }
  const emoji = buttons(element('emoji-picker')).filter(b => hasClass(b, 'ui-close'));
  assert.equal(emoji.length, 1, 'the composer emoji list has a ✕');
  assert.equal(emoji[0]['data-cryptirc-click'], 'closeEmojiPicker');
  assert.match(controls, /closeEmojiPicker: \(\)=>\{const p=document\.getElementById\('emoji-picker'\);if\(p\)p\.style\.display='none';/, 'it hides the emoji list');
  // Built in code: the topic (⋮) menu and the message menu sheet.
  assert.match(fn('showTopicMenu'), /topic-menu-head[\s\S]*ui-close[\s\S]*closeTopicMenu\(\)/, 'the ⋮ menu has a ✕ closing it');
  const reactions = read('reactions.js');
  assert.match(reactions, /class="ui-close ma-close" aria-label="Close"/, 'the message menu sheet has a ✕');
  assert.match(reactions, /querySelector\('\.ma-close'\)\?\.addEventListener\('click',\(\) => closeChatMessageActions\(true\)\)/);
  assert.match(reactions, /if \(event\.target\.closest\?\.\('\.ma-close'\)\) return;/, 'a tap on it is not taken for a drag of the sheet');
});
