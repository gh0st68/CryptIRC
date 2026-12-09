// One lane of the matrix (one IRC server type), run INSIDE its network namespace by
// run-matrix.mjs. Runs the lane's tests side by side while their IRC connections stay within
// the lane's budget (per-IP limits of the IRC server) and the machine has memory left; each
// test runs in its own PID namespace, so whatever it leaves behind dies with it.
// Usage: node lane.mjs <plan.json>   → <lane dir>/<test>.log and <lane dir>/results.jsonl
import {spawn} from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';

const plan = JSON.parse(fs.readFileSync(process.argv[2], 'utf8'));
const results = path.join(plan.dir, 'results.jsonl');
const pause = ms => new Promise(r => setTimeout(r, ms));
const memFreeMb = () => { try { return Number(/MemAvailable:\s+(\d+)/.exec(fs.readFileSync('/proc/meminfo', 'utf8'))[1]) / 1024; } catch (_) { return 1e9; } };

function count(text) {
  let pass = 0, fail = 0, skip = 0;
  for (const l of text.split('\n')) {
    if (/^ok /.test(l) || /^PASS[: ]/.test(l) || /^✔ /.test(l)) pass++;
    else if (/^(NOT OK|not ok) /.test(l) || /^FAIL[: ]/.test(l) || /^✖ /.test(l)) fail++;
    else if (/^SKIP /.test(l)) skip++;
    let m;
    if ((m = /^# pass (\d+)$/.exec(l)) || (m = /^ℹ pass (\d+)$/.exec(l))) pass = Math.max(pass, Number(m[1]));
    if ((m = /^# fail (\d+)$/.exec(l)) || (m = /^ℹ fail (\d+)$/.exec(l))) fail = Math.max(fail, Number(m[1]));
    if ((m = /^(\d+) passed/.exec(l))) pass = Math.max(pass, Number(m[1]));
    if ((m = /^PASSED\b.*?(\d+)\/(\d+)/.exec(l))) pass = Math.max(pass, Number(m[1]));
    if (/^\s+ok\s/.test(l)) pass++;
    if (/^\s+(NOT OK|not ok|FAIL)\b/.test(l)) fail++;
    // {"passed":n,"total":t,"failed":[…]} result line of the offline Chromium suites
    if ((m = /^\{"passed":(\d+),"total":(\d+),"failed":\[(.*?)\]/.exec(l))) {
      pass = Math.max(pass, Number(m[1]));
      fail = Math.max(fail, Number(m[2]) - Number(m[1]), m[3] ? m[3].split('","').length : 0);
    }
  }
  return {pass, fail, skip};
}

function run(test) {
  return new Promise(resolve => {
    const log = fs.openSync(test.log, 'w');
    fs.writeSync(log, `# ${test.id} on ${plan.lane}: ${test.cmd.join(' ')}\n# env ${Object.entries(test.envShown || {}).map(([k, v]) => k + '=' + v).join(' ')}\n`);
    const t0 = Date.now();
    const child = spawn('timeout', ['-s', 'KILL', String(test.timeout), 'unshare', '-pf', '--kill-child', ...test.cmd],
      {cwd: test.cwd, env: {...process.env, ...test.env}, stdio: ['ignore', log, log]});
    child.on('exit', (code, signal) => {
      fs.closeSync(log);
      const secs = Math.round((Date.now() - t0) / 1000);
      const text = fs.readFileSync(test.log, 'utf8');
      const c = count(text);
      const timedOut = code === 124 || code === 137 || (signal && secs >= test.timeout);
      const status = timedOut ? 'TIMEOUT' : code === 0 && c.fail === 0 ? 'PASS' : 'FAIL';
      const firstFail = (text.split('\n').find(l => /^(NOT OK|not ok|FAIL[: ]|✖ )/.test(l)) ||
        (status !== 'PASS' ? text.trim().split('\n').filter(l => !/^#|^ok /.test(l)).slice(-1)[0] : '') || '').slice(0, 300);
      const row = {lane: plan.lane, test: test.id, status, rc: code, ...c, secs, log: path.basename(test.log), firstFail};
      fs.appendFileSync(results, JSON.stringify(row) + '\n');
      console.log(`[${plan.lane}] ${status.padEnd(7)} ${test.id} (${c.pass} ok, ${c.fail} failed, ${c.skip} skipped, ${secs}s)`);
      resolve(row);
    });
  });
}

const queue = [...plan.tests];
const running = new Set();
let used = 0, lastStart = 0;
console.log(`[${plan.lane}] ${queue.length} test(s), connection budget ${plan.budget}`);
while (queue.length || running.size) {
  const i = queue.findIndex(t => !running.size || used + t.conns <= plan.budget);
  const memOk = !running.size || memFreeMb() >= plan.minFreeMb;
  if (i >= 0 && memOk && Date.now() - lastStart >= plan.staggerMs) {
    const [t] = queue.splice(i, 1);
    used += t.conns; lastStart = Date.now();
    const p = run(t).then(() => { used -= t.conns; running.delete(p); });
    running.add(p);
    continue;
  }
  await Promise.race([...running, pause(2000)]);
}
console.log(`[${plan.lane}] done`);
