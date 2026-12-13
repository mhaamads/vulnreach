// End-to-end self-check: runs vulnreach on a fixture with known vulnerable packages.
// Needs network (npm registry + GitHub). Run: npm test
import { spawnSync } from 'node:child_process';
import { existsSync } from 'node:fs';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import assert from 'node:assert/strict';

const here = dirname(fileURLToPath(import.meta.url));
const fixture = join(here, 'fixture');
const run = (cmd, args) => spawnSync(cmd, args, { cwd: fixture, encoding: 'utf8', shell: process.platform === 'win32' });

if (!existsSync(join(fixture, 'node_modules'))) assert.equal(run('npm', ['ci', '--no-audit', '--no-fund']).status, 0, 'npm ci failed');
const r = run(process.execPath, [join(here, '..', 'index.js'), '--no-cache']);
const out = r.stdout;

const expect = [
  [/CALLED\s+HIGH\s+lodash/, 'lodash is called'],
  [/src\/app\.js:5 → template\(\)/, 'direct call: _.template at line 5'],
  [/src\/app\.js:11 → via body-parser → qs → parse\w+\(\)/, 'indirect call: body-parser → qs at line 11'],
  [/NOT REACHABLE\s+CRITICAL minimist/, 'minimist is installed but never imported'],
];
let failed = 0;
for (const [re, what] of expect) {
  const ok = re.test(out);
  console.log(`${ok ? 'ok  ' : 'FAIL'} ${what}`);
  if (!ok) failed++;
}
if (r.status !== 1) { console.log(`FAIL exit code is 1 when something is called (got ${r.status})`); failed++; } else console.log('ok   exit code is 1');
if (failed) { console.log('\n--- output ---\n' + out + r.stderr); process.exit(1); }
