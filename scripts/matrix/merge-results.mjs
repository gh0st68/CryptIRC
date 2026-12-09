// Merge the results of several matrix runs (e.g. a re-run of a few tests) into one setup × test
// table: for each (lane, test) the LAST run given wins. Usage:
//   node merge-results.mjs <results dir> [<results dir> …] > merged.md
import fs from 'node:fs';
import path from 'node:path';

const rows = new Map();
for (const dir of process.argv.slice(2)) {
  for (const lane of fs.readdirSync(dir)) {
    const f = path.join(dir, lane, 'results.jsonl');
    if (!fs.existsSync(f)) continue;
    for (const l of fs.readFileSync(f, 'utf8').split('\n').filter(Boolean)) {
      const r = JSON.parse(l);
      rows.set(r.lane + '\t' + r.test, {...r, run: path.basename(dir)});
    }
  }
}
const all = [...rows.values()];
const lanes = [...new Set(all.map(r => r.lane))].filter(l => l !== 'offline').sort();
const tests = [...new Set(all.filter(r => r.lane !== 'offline').map(r => r.test))].sort();
const cell = r => !r ? '–' : r.status === 'PASS' ? `PASS ${r.pass}` : `${r.status} ${r.fail}/${r.pass + r.fail}`;
let md = `| test | ${lanes.join(' | ')} |\n|---|${lanes.map(() => '---').join('|')}|\n`;
for (const t of tests) md += `| ${t} | ${lanes.map(l => cell(rows.get(l + '\t' + t))).join(' | ')} |\n`;
const off = all.filter(r => r.lane === 'offline');
if (off.length) md += `\nOffline lane: ${off.filter(r => r.status === 'PASS').length}/${off.length} suites pass, ${off.reduce((a, r) => a + r.pass, 0)} checks.\n`;
md += '\nNot passing:\n\n' + all.filter(r => r.status !== 'PASS').map(r => `- ${r.lane} / ${r.test} (${r.run}): ${r.status} — ${String(r.firstFail || '').slice(0, 220)}`).join('\n') + '\n';
process.stdout.write(md);
