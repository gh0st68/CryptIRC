#!/usr/bin/env node
// CryptIRC live test matrix: every scenario on every IRC server type, IN PARALLEL.
// One lane per IRC setup (scripts/matrix/setups.conf), each in its own network + PID namespace
// (scripts/matrix/netns.sh: own loopback, so web ports, Chromium DevTools ports and unix sockets
// of two lanes can never collide), running the setup's tests (scripts/matrix/catalog.conf) side
// by side within an IRC-connection budget (per-IP limits). Plus one "offline" lane with the
// worktree's browser/vm suites that need no IRC. Results: <results>/<lane>/<test>.log,
// results.jsonl, summary.md (setup × test table), summary.tsv. Exit 1 on any failure.
//
// Usage: node scripts/run-matrix.mjs [options]   (or scripts/run-matrix.sh …)
//   -w, --worktree DIR      worktree under test (default: the checkout this script is in)
//       --web BIN --core BIN  its release binaries (default <worktree>-target/release/{cryptirc,irc_core},
//                           else <worktree>/target/release/…)
//       --prev-web/--prev-core BIN   previous release (default $CRYPTIRC_PREV_WEB/$CRYPTIRC_PREV_CORE, else the build itself)
//       --old-web/--old-core BIN     0.5.46 (default $CRYPTIRC_OLD_WEB/$CRYPTIRC_OLD_CORE; tests needing it are skipped without)
//   -s, --setups a,b,…      IRC setups (default: every setup in setups.conf that answers)
//   -t, --tests a,b,…       only these test ids (catalog ids, id@setup, or "offline"); -x, --exclude a,b,…
//       --no-offline        skip the offline lane;  --offline-only
//   -j, --jobs N            lanes at once (default: all)
//       --lane-conns N      IRC connections per lane at a time (default 8)
//       --min-free-mb N     do not start another test while less memory is free (default 3000)
//   -r, --results DIR       (default <worktree>-target/results/<time>)
//       --live-root DIR     SHORT folder for data dirs / unix sockets (default /tmp/cm)
//       --skip-down         a requested setup that does not answer is reported, not a failure
//       --restart-servers   restart the pairs that have a control dir in setups.conf (ratbox, bahamut, solanum:
//                           clears ratbox/solanum's 12-hour target-change penalty) and wait for their link
//       --list              print the plan and exit
import {spawn, execFileSync} from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {fileURLToPath} from 'node:url';

const here = path.dirname(fileURLToPath(import.meta.url));
const MX = path.join(here, 'matrix');
const HOME = os.homedir();
const args = process.argv.slice(2);
const opt = {worktree: path.resolve(here, '..'), jobs: 0, laneConns: 8, minFreeMb: 3000, offline: true, offlineOnly: false,
  skipDown: false, list: false, setups: null, tests: null, exclude: []};
for (let i = 0; i < args.length; i++) {
  const a = args[i], v = () => args[++i];
  if (a === '-w' || a === '--worktree') opt.worktree = path.resolve(v());
  else if (a === '--web') opt.web = path.resolve(v());
  else if (a === '--core') opt.core = path.resolve(v());
  else if (a === '--prev-web') opt.prevWeb = path.resolve(v());
  else if (a === '--prev-core') opt.prevCore = path.resolve(v());
  else if (a === '--old-web') opt.oldWeb = path.resolve(v());
  else if (a === '--old-core') opt.oldCore = path.resolve(v());
  else if (a === '-s' || a === '--setups') opt.setups = v().split(',').filter(Boolean);
  else if (a === '-t' || a === '--tests') opt.tests = v().split(',').filter(Boolean);
  else if (a === '-x' || a === '--exclude') opt.exclude = v().split(',').filter(Boolean);
  else if (a === '--no-offline') opt.offline = false;
  else if (a === '--offline-only') opt.offlineOnly = true;
  else if (a === '-j' || a === '--jobs') opt.jobs = Number(v());
  else if (a === '--lane-conns') opt.laneConns = Number(v());
  else if (a === '--min-free-mb') opt.minFreeMb = Number(v());
  else if (a === '-r' || a === '--results') opt.results = path.resolve(v());
  else if (a === '--live-root') opt.liveRoot = path.resolve(v());
  else if (a === '--skip-down') opt.skipDown = true;
  else if (a === '--restart-servers') opt.restart = true;
  else if (a === '--list') opt.list = true;
  else if (a === '-h' || a === '--help') { { const src = fs.readFileSync(fileURLToPath(import.meta.url), 'utf8').split('\n').slice(1); console.log(src.slice(0, src.findIndex(l => !l.startsWith('//'))).map(l => l.slice(3)).join('\n')); } process.exit(0); }
  else { console.error('unknown option ' + a); process.exit(2); }
}
const exists = p => { try { fs.accessSync(p, fs.constants.X_OK); return true; } catch (_) { return false; } };
const firstBin = (...c) => c.find(exists) || c[0];
const WT = opt.worktree;
const WEB = opt.web || firstBin(`${WT}-target/release/cryptirc`, `${WT}/target/release/cryptirc`);
const CORE = opt.core || firstBin(`${WT}-target/release/irc_core`, `${WT}/target/release/irc_core`);
const PREV_WEB = opt.prevWeb || process.env.CRYPTIRC_PREV_WEB || WEB;
const PREV_CORE = opt.prevCore || process.env.CRYPTIRC_PREV_CORE || CORE;
const OLD_WEB = opt.oldWeb || process.env.CRYPTIRC_OLD_WEB || '';
const OLD_CORE = opt.oldCore || process.env.CRYPTIRC_OLD_CORE || '';
for (const [n, b] of [['web', WEB], ['core', CORE]]) if (!exists(b)) { console.error(`missing ${n} binary ${b}`); process.exit(2); }
if (!fs.existsSync(path.join(WT, 'scripts'))) { console.error('not a CryptIRC worktree: ' + WT); process.exit(2); }
const stampNow = new Date().toISOString().replace(/[-:]/g, '').replace(/\..*/, '').replace('T', '-');
const RES = opt.results || path.join(`${WT}-target`, 'results', stampNow);
const LIVE = path.join(opt.liveRoot || '/tmp/cm', stampNow.slice(-6));
fs.mkdirSync(RES, {recursive: true});
fs.mkdirSync(LIVE, {recursive: true});

// ── setups, probed ──
const setups = fs.readFileSync(path.join(MX, 'setups.conf'), 'utf8').split('\n').filter(l => l.trim() && !l.startsWith('#')).map(l => {
  const [name, a, b, extra, feats, control = '-'] = l.trim().split(/\s+/);
  return {name, a: Number(a), b: Number(b), extra: extra === '-' ? [] : extra.split(',').map(Number), features: new Set(feats === '-' ? [] : feats.split(',')),
    control: control === '-' ? null : control.replace(/^~(?=\/)/, HOME)};
});
let wanted = opt.setups ? setups.filter(s => opt.setups.includes(s.name)) : setups;
if (opt.setups) for (const n of opt.setups) if (!setups.some(s => s.name === n)) { console.error('unknown setup ' + n); process.exit(2); }
if (opt.offlineOnly) wanted = [];
if (opt.restart && !opt.list) {
  for (const s of wanted.filter(s => s.control)) {
    console.log(`restarting ${s.name} (${s.control})`);
    try { execFileSync('bash', [path.join(s.control, 'stop.sh')], {stdio: 'inherit', timeout: 60000}); } catch (e) { console.log('  stop: ' + e.message); }
    execFileSync('sleep', ['2']);
    execFileSync('bash', [path.join(s.control, 'start.sh')], {stdio: 'inherit', timeout: 60000});
  }
  // The leaves reconnect to their hub every 30 s: wait until each pair sees 2 servers.
  for (const s of wanted.filter(s => s.control && s.a !== s.b)) {
    const stop = Date.now() + 120000;
    while (Date.now() < stop) {
      execFileSync('sleep', ['5']);
      const p = JSON.parse(execFileSync(process.execPath, [path.join(MX, 'probe.mjs'), '127.0.0.1', String(s.a)], {encoding: 'utf8', timeout: 60000}).trim());
      if (p.up && p.servers >= 2) { console.log(`  ${s.name}: linked (${p.servers} servers)`); break; }
    }
  }
}
const ports = [...new Set(wanted.flatMap(s => [s.a, s.b]))];
const probes = {};
if (ports.length) {
  const out = execFileSync(process.execPath, [path.join(MX, 'probe.mjs'), '127.0.0.1', ...ports.map(String)], {encoding: 'utf8', timeout: 60000});
  for (const l of out.trim().split('\n')) { const p = JSON.parse(l); probes[p.port] = p; }
}
const down = [];
for (const s of wanted) {
  const pa = probes[s.a], pb = probes[s.b];
  s.up = !!(pa?.up && pb?.up);
  if (!s.up) { down.push(s.name); continue; }
  s.features.add('up');
  if (Math.min(pa.nicklen, pb.nicklen) >= 30) s.features.add('nick30');
  if (pa.callerid) s.features.add('callerid');
  // K's 50-character channel: fine where allowed, or where the server refuses it (Unreal: it then
  // uses 32); a server that silently cuts the name (bahamut) breaks that test's join check.
  if (Math.min(pa.channellen, pb.channellen) >= 50 || s.features.has('unreal')) s.features.add('chanfit');
  s.info = `${pa.version || '?'} / ${pa.network || '?'} nicklen ${pa.nicklen} chanlen ${pa.channellen}`;
}
const global = new Set(['prev']);
if (exists(OLD_WEB) && exists(OLD_CORE)) global.add('old0546');

// ── catalog ──
const vars = {OLD_WEB, OLD_CORE, PREV_WEB, PREV_CORE, WEB, CORE};
const catalog = fs.readFileSync(path.join(MX, 'catalog.conf'), 'utf8').split('\n').filter(l => l.trim() && !l.startsWith('#')).map(l => {
  const [body, tags = ''] = l.split('# tags:');
  const [id, where, file, needs, timeout, conns, ...env] = body.trim().split(/\s+/);
  return {id, where, file, needs: needs === '-' ? [] : needs.split(','), timeout: Number(timeout), conns: Number(conns),
    env: Object.fromEntries(env.map(e => { const k = e.slice(0, e.indexOf('=')); const val = e.slice(e.indexOf('=') + 1).replace(/\$([A-Z_]+)/g, (_, n) => vars[n] ?? ''); return [k, val]; })),
    tags: tags.trim().split(/[ ,]+/).filter(Boolean)};
});
// -t id (everywhere) or id@setup (only on that setup); -x the same.
const hit = (list, t, s) => list.some(x => x === t.id || (s && x === t.id + '@' + s.name));
const selected = (t, s) => (!opt.tests || hit(opt.tests, t, s)) && !hit(opt.exclude, t, s);
const fits = (t, s) => t.needs.every(n => n.startsWith('!') ? !(s.features.has(n.slice(1)) || global.has(n.slice(1))) : (s.features.has(n) || global.has(n)));

const lanes = [];
let laneNo = 0;
for (const s of wanted.filter(s => s.up && (!opt.tests || catalog.some(t => selected(t, s))))) {
  const dir = path.join(RES, s.name);
  fs.mkdirSync(dir, {recursive: true});
  const live = path.join(LIVE, 'L' + (++laneNo));
  fs.mkdirSync(path.join(live, 'tmp'), {recursive: true});
  const base = {IRC_HOST: '11.22.33.44', IRC_PORT: String(s.a), IRC_PORT_B: String(s.b), IRC_LEAF_PORT: String(s.b),
    CRYPTIRC_BIN: WEB, CRYPTIRC_CORE_BIN: CORE, CRYPTIRC_WORKTREE: WT, LIVE_DATA: live, TMPDIR: path.join(live, 'tmp')};
  const tests = catalog.filter(t => selected(t, s) && fits(t, s)).map(t => {
    const script = t.where === 'wt' ? path.join(WT, t.file) : path.join(MX, t.file);
    const env = {...base, ...t.env};
    const envShown = {IRC_PORT: env.IRC_PORT, IRC_PORT_B: env.IRC_PORT_B, ...t.env};
    return {id: t.id, cmd: [process.execPath, script], cwd: WT, env, envShown, timeout: t.timeout, conns: Math.min(t.conns, opt.laneConns), log: path.join(dir, t.id + '.log')};
  });
  const skipped = catalog.filter(t => selected(t, s) && !fits(t, s)).map(t => ({test: t.id, why: 'needs ' + t.needs.join(',')}));
  lanes.push({lane: s.name, setup: s, dir, live, ports: [...new Set([s.a, s.b, ...s.extra])], tests, skipped});
}
// Offline lane: browser / vm suites of the worktree that need no IRC and no CryptIRC server.
if (opt.offline && (!opt.tests || opt.tests.includes('offline') || opt.offlineOnly)) {
  const dir = path.join(RES, 'offline');
  fs.mkdirSync(dir, {recursive: true});
  const live = path.join(LIVE, 'L0');
  fs.mkdirSync(path.join(live, 'tmp'), {recursive: true});
  const sd = path.join(WT, 'scripts');
  const names = fs.readdirSync(sd).filter(f => /^test-e2e-.*\.mjs$/.test(f) && !/-live\.mjs$/.test(f) || f === 'test-e2e-psk-live.mjs').sort()
    .concat(['test-r3-C.mjs', 'test-closed-pms-sync.mjs', 'test-interactions.mjs', 'test-ui-fixes.mjs', 'test-notices.mjs', 'test-push.mjs',
      'test-service-worker.mjs', 'test-quit-message.js', 'test-topic-dedup.js', 'test-smart-paste-expiry.js'].filter(f => fs.existsSync(path.join(sd, f))));
  const heavy = f => /interactions|ui-fixes|notices|push\.mjs|psk-live|psk-display|native-setup|r3-C\.mjs|closed-pms-sync|smart-paste/.test(f);
  const tests = names.filter(f => !opt.exclude.includes(f)).map(f => ({id: f.replace(/\.(m?js)$/, ''), cmd: [process.execPath, path.join(sd, f)], cwd: WT,
    env: {TMPDIR: path.join(live, 'tmp'), CRYPTIRC_WORKTREE: WT}, envShown: {}, timeout: heavy(f) ? 1800 : 600, conns: heavy(f) ? 3 : 1, log: path.join(dir, f.replace(/\.(m?js)$/, '') + '.log')}));
  lanes.push({lane: 'offline', dir, live, ports: [], tests, skipped: [], offline: true});
}

const planText = lanes.map(l => `${l.lane.padEnd(14)} ${l.setup ? `${l.setup.a}/${l.setup.b} ${l.setup.info}` : 'no IRC'}\n` +
  l.tests.map(t => `    ${t.id} (${t.conns} conns, ≤${t.timeout}s)`).join('\n') + (l.skipped.length ? `\n    n/a: ${l.skipped.map(x => x.test).join(', ')}` : '')).join('\n');
console.log(`Worktree ${WT}\nweb ${WEB}\ncore ${CORE}\nprev ${PREV_WEB}\nold-0546 ${global.has('old0546') ? OLD_WEB : '(missing)'}\nresults ${RES}\n` +
  (down.length ? `DOWN: ${down.join(', ')}\n` : '') + planText);
fs.writeFileSync(path.join(RES, 'plan.txt'), planText + '\n');
if (opt.list) process.exit(0);

// ── run the lanes ──
const t0 = Date.now();
const runLane = lane => new Promise(resolve => {
  const plan = {lane: lane.lane, dir: lane.dir, budget: lane.offline ? 8 : opt.laneConns, minFreeMb: opt.minFreeMb, staggerMs: lane.offline ? 500 : 8000, tests: lane.tests};
  const planFile = path.join(lane.dir, 'plan.json');
  fs.writeFileSync(planFile, JSON.stringify(plan, null, 1));
  fs.writeFileSync(path.join(lane.dir, 'results.jsonl'), '');
  const out = fs.openSync(path.join(lane.dir, 'lane.log'), 'w');
  const child = spawn(path.join(MX, 'netns.sh'), [lane.ports.join(' '), WT, process.execPath, path.join(MX, 'lane.mjs'), planFile],
    {env: {...process.env, MATRIX_SOCK_DIR: lane.live}, stdio: ['ignore', 'pipe', out]});
  child.stdout.on('data', d => { process.stdout.write(d); fs.writeSync(out, d); });
  child.on('exit', code => { fs.closeSync(out); resolve(code); });
});
const jobs = opt.jobs > 0 ? opt.jobs : lanes.length;
const pending = [...lanes];
const active = new Set();
while (pending.length || active.size) {
  while (pending.length && active.size < jobs) {
    const l = pending.shift();
    const p = runLane(l).then(() => active.delete(p));
    active.add(p);
  }
  await Promise.race(active);
}

// ── summary ──
const rows = [];
for (const l of lanes) {
  const file = path.join(l.dir, 'results.jsonl');
  const got = fs.existsSync(file) ? fs.readFileSync(file, 'utf8').trim().split('\n').filter(Boolean).map(x => JSON.parse(x)) : [];
  for (const t of l.tests) if (!got.some(r => r.test === t.id)) got.push({lane: l.lane, test: t.id, status: 'NOT RUN', pass: 0, fail: 0, skip: 0, secs: 0});
  rows.push(...got);
}
const fsum = r => r.status === 'PASS' ? `PASS ${r.pass}${r.skip ? ` (${r.skip} skip)` : ''}` : `**${r.status}** ${r.fail}/${r.pass + r.fail}`;
const laneNames = lanes.filter(l => !l.offline).map(l => l.lane);
const testIds = [...new Set(lanes.filter(l => !l.offline).flatMap(l => l.tests.map(t => t.id)))];
let md = `# Test matrix results ${stampNow}\n\nWorktree \`${WT}\`, web \`${WEB}\`, core \`${CORE}\`, prev \`${PREV_WEB}\`. ` +
  `Wall time ${Math.round((Date.now() - t0) / 60000)} min.${down.length ? ` Down: ${down.join(', ')}.` : ''}\n\n`;
if (laneNames.length) {
  md += `| test | ${laneNames.join(' | ')} |\n|---|${laneNames.map(() => '---').join('|')}|\n`;
  for (const id of testIds) md += `| ${id} | ${laneNames.map(n => { const r = rows.find(r => r.lane === n && r.test === id); const l = lanes.find(x => x.lane === n);
    return r ? fsum(r) : l.skipped.some(x => x.test === id) ? 'n/a' : '–'; }).join(' | ')} |\n`;
}
const off = rows.filter(r => r.lane === 'offline');
if (off.length) md += `\nOffline suites (no IRC): ${off.filter(r => r.status === 'PASS').length}/${off.length} pass, ${off.reduce((a, r) => a + r.pass, 0)} checks.` +
  (off.some(r => r.status !== 'PASS') ? ` Not passing: ${off.filter(r => r.status !== 'PASS').map(r => `${r.test} (${r.status})`).join(', ')}.` : '') + '\n';
const bad = rows.filter(r => r.status !== 'PASS');
if (bad.length) md += `\n## Not passing\n\n` + bad.map(r => `- ${r.lane} / ${r.test}: ${r.status} (${r.fail} failed, ${r.pass} ok, ${r.secs}s, \`${r.lane}/${r.log || ''}\`) ${r.firstFail ? '— `' + String(r.firstFail).replace(/`/g, "'") + '`' : ''}`).join('\n') + '\n';
fs.writeFileSync(path.join(RES, 'summary.md'), md);
fs.writeFileSync(path.join(RES, 'summary.tsv'), ['lane\ttest\tstatus\tpass\tfail\tskip\tsecs'].concat(rows.map(r => [r.lane, r.test, r.status, r.pass, r.fail, r.skip, r.secs].join('\t'))).join('\n') + '\n');
console.log('\n' + md + `\nResults: ${RES}`);
try { fs.rmSync(LIVE, {recursive: true, force: true}); } catch (_) {}
process.exit(bad.length || (down.length && !opt.skipDown) ? 1 : 0);
