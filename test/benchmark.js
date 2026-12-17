// Accuracy benchmark: small projects where the right answer is known from the advisory text.
// Each case pins a vulnerable version, makes one call, and says whether the advisory's vulnerable code is reached.
// Run: npm run benchmark   (needs network; installs each case in a temp folder)
import { spawnSync } from 'node:child_process';
import { mkdtempSync, writeFileSync, mkdirSync, rmSync } from 'node:fs';
import { join, dirname } from 'node:path';
import { tmpdir } from 'node:os';
import { fileURLToPath } from 'node:url';

const cli = join(dirname(fileURLToPath(import.meta.url)), '..', 'index.js');
const CASES = [
  // [dependency, code, advisory, expected: called | not]
  ['lodash@4.17.20', "_.template('<%= x %>')", 'GHSA-35jh-r3h4-6jhm', 'called', "import _ from 'lodash';"],
  ['lodash@4.17.20', '_.chunk([1, 2, 3], 2)', 'GHSA-35jh-r3h4-6jhm', 'not', "import _ from 'lodash';"],
  ['lodash@4.17.20', "_.omit({ a: 1 }, 'a')", 'GHSA-xxjr-mmjv-4gpg', 'called', "import _ from 'lodash';"],
  ['qs@6.5.2', "qs.parse('a[b]=1')", 'GHSA-hrpp-h998-j3pp', 'called', "import qs from 'qs';"],
  ['qs@6.5.2', 'qs.stringify({ a: 1 })', 'GHSA-hrpp-h998-j3pp', 'not', "import qs from 'qs';"],
  ['minimist@1.2.5', 'minimist(process.argv.slice(2))', 'GHSA-xvch-5gv4-984h', 'called', "import minimist from 'minimist';"],
  ['semver@5.7.1', "semver.satisfies('1.2.3', process.argv[2])", 'GHSA-c2qf-rxjj-qqgw', 'called', "import semver from 'semver';"],
  ['semver@5.7.1', "semver.valid('1.2.3')", 'GHSA-c2qf-rxjj-qqgw', 'not', "import semver from 'semver';"],
  ['dompurify@3.4.17', 'DOMPurify.sanitize(html, { SAFE_FOR_TEMPLATES: true })', 'GHSA-qm7q-q8h9-jg8q', 'called', "import DOMPurify from 'dompurify';\nconst html = process.argv[2];"],
  ['body-parser@1.19.0', 'app.use(bodyParser.json())', 'GHSA-qwcr-r2fm-qrc7', 'not', "import bodyParser from 'body-parser';\nconst app = { use() {} };"],
];

const rows = [];
let tp = 0, fp = 0, fn = 0, tn = 0;
for (const [dep, code, advisory, expected, header] of CASES) {
  const dir = mkdtempSync(join(tmpdir(), 'vulnreach-bench-'));
  const [name, version] = [dep.slice(0, dep.lastIndexOf('@')), dep.slice(dep.lastIndexOf('@') + 1)];
  writeFileSync(join(dir, 'package.json'), JSON.stringify({ name: 'bench', private: true, type: 'module', dependencies: { [name]: version } }));
  mkdirSync(join(dir, 'src'));
  writeFileSync(join(dir, 'src', 'index.js'), `${header}\nexport function run() {\n  return ${code};\n}\n`);
  spawnSync('npm', ['install', '--no-audit', '--no-fund', '--ignore-scripts'], { cwd: dir, shell: process.platform === 'win32' });
  const r = spawnSync(process.execPath, [cli, '--json'], { cwd: dir, encoding: 'utf8' });
  let got = 'error';
  try {
    const a = JSON.parse(r.stdout).packages.find((p) => p.name === name)?.advisories.find((x) => x.id === advisory);
    got = !a ? 'missing' : a.status === 'called' ? 'called' : 'not';
  } catch {}
  if (expected === 'called') got === 'called' ? tp++ : fn++; else got === 'called' ? fp++ : tn++;
  rows.push(`${got === expected ? 'ok  ' : 'MISS'} ${dep.padEnd(19)} ${code.padEnd(56)} expected ${expected.padEnd(6)} got ${got}`);
  rmSync(dir, { recursive: true, force: true });
}
console.log(rows.join('\n'));
console.log(`\n${tp + tn}/${CASES.length} correct. Vulnerable calls found: ${tp}/${tp + fn}. False alarms: ${fp}/${fp + tn}.`);
