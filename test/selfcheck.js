// End-to-end self-check: runs vulnreach on a fixture with known vulnerable packages.
// Needs network (npm registry + GitHub). Run: npm test
import { spawnSync } from 'node:child_process';
import { existsSync, copyFileSync } from 'node:fs';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import assert from 'node:assert/strict';

const here = dirname(fileURLToPath(import.meta.url));
const fixture = join(here, 'fixture');
const run = (cmd, args) => spawnSync(cmd, args, { cwd: fixture, encoding: 'utf8', shell: process.platform === 'win32' });

// The fixture's manifests are stored under other names so GitHub doesn't raise Dependabot alerts
// for packages that are vulnerable on purpose.
copyFileSync(join(fixture, 'fixture.package.json'), join(fixture, 'package.json'));
copyFileSync(join(fixture, 'fixture.package-lock.json'), join(fixture, 'package-lock.json'));
if (!existsSync(join(fixture, 'node_modules'))) assert.equal(run('npm', ['ci', '--no-audit', '--no-fund']).status, 0, 'npm ci failed');
const r = run(process.execPath, [join(here, '..', 'index.js'), '--no-cache', '--json']);
let report;
try { report = JSON.parse(r.stdout); } catch { console.log('FAIL --json output is not JSON\n' + r.stdout + r.stderr); process.exit(1); }
const pkg = (n) => report.packages.find((p) => p.name === n) || {};
const call = (n, line, fn, file = 'src/app.js') => (pkg(n).calls || []).some((c) => c.file === file && c.line === line && c.functions.includes(fn));

const checks = [
  [pkg('lodash').status === 'called', 'lodash is called'],
  [call('lodash', 5, 'template'), 'direct call: _.template at src/app.js:5'],
  [(pkg('qs').calls || []).some((c) => c.line === 11 && c.via.includes('body-parser')), 'indirect call: src/app.js:11 → body-parser → qs'],
  [pkg('qs').status === 'called' && pkg('qs').importPath[0] === 'src/app.js', 'qs found through the app, though a config file imports it first'],
  [pkg('minimist').status === 'imported' && /only used by 1 test file/.test(pkg('minimist').advisories[0].reason), 'minimist only used by a test file'],
  [call('lodash', 3, 'template', 'src/auto.js'), 'auto-imported template() with no import line is found'],
  [report.summary.called === 3, 'summary counts 3 called packages'],
  [r.status === 1, 'exit code is 1 when something is called'],
];
// pnpm/yarn/bun path: same project, advisories looked up from node_modules instead of npm audit
const reg = run(process.execPath, [join(here, '..', 'index.js'), '--no-cache', '--json', '--pm', 'bun']);
const verdicts = (rep) => rep.packages.map((p) => `${p.name}:${p.status}`).sort().join(' ');
let regReport; try { regReport = JSON.parse(reg.stdout); } catch {}
checks.push([regReport && verdicts(regReport) === verdicts(report), 'pnpm/yarn/bun mode gives the same verdicts as npm audit mode']);
let failed = 0;
for (const [ok, what] of checks) { console.log(`${ok ? 'ok  ' : 'FAIL'} ${what}`); if (!ok) failed++; }
if (failed) { console.log('\n--- output ---\n' + r.stdout + r.stderr); process.exit(1); }
