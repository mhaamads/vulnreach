#!/usr/bin/env node
// Run at a project root. npm audit -> import walk (is the package loaded?) -> fix-commit diffs (which functions are vulnerable?)
// -> Jelly call graph (does your code call them, directly or through other packages?)
import { spawnSync, spawn } from 'node:child_process';
import { readFileSync, readdirSync, existsSync, writeFileSync, mkdtempSync, rmSync, mkdirSync, symlinkSync, realpathSync } from 'node:fs';
import { join, dirname, relative, extname, sep, resolve, parse as parsePath } from 'node:path';
import { builtinModules, createRequire } from 'node:module';
import { tmpdir, homedir } from 'node:os';
import { parse } from '@babel/parser';
import semver from 'semver';
import { fixedFunctions, versionDiffFunctions, namesFromText, eachFunction, PARSE_OPTS } from './fixdiff.js';

const root = process.cwd();
const die = (msg) => { console.error(msg); process.exit(2); };
const arg = (name) => { const i = process.argv.indexOf(name); return i > 0 ? process.argv[i + 1] : undefined; };
const tty = process.stdout.isTTY;
const color = (code, s) => (tty ? `\x1b[${code}m${s}\x1b[0m` : s);
const step = (s) => process.stderr.isTTY && process.stderr.write(color(90, `${s}\n`));
if (!existsSync(join(root, 'package.json'))) die('No package.json here. Run this at the root of your project.');

// Package manager: --pm, else the lockfile. npm uses `npm audit`; the others are checked straight from node_modules.
const has = (f) => existsSync(join(root, f));
const pm = arg('--pm') || (has('package-lock.json') || has('npm-shrinkwrap.json') ? 'npm'
  : has('pnpm-lock.yaml') ? 'pnpm' : has('bun.lock') || has('bun.lockb') ? 'bun' : has('yarn.lock') ? 'yarn' : 'npm');
if (!['npm', 'pnpm', 'yarn', 'bun'].includes(pm)) die(`Unknown --pm ${pm}. Use npm, pnpm, yarn or bun.`);
if (!has('node_modules')) {
  if (has('.pnp.cjs')) die("Yarn Plug'n'Play isn't supported. Add `nodeLinker: node-modules` to .yarnrc.yml, then run `yarn install`.");
  die(`No node_modules here. Run \`${pm} install\` first.`);
}

// Every installed package: real folder -> { name, version }. Handles npm, yarn, bun and pnpm's .pnpm store.
function installedPackages() {
  const out = new Map();
  const list = (d) => { try { return readdirSync(d); } catch { return []; } };
  const walk = (nm) => {
    for (const n of list(nm)) {
      if (n === '.pnpm') { for (const id of list(join(nm, n))) walk(join(nm, n, id, 'node_modules')); continue; }
      if (n.startsWith('.')) continue;
      if (n.startsWith('@')) { for (const s of list(join(nm, n))) visit(join(nm, n, s)); continue; }
      visit(join(nm, n));
    }
  };
  const visit = (dir) => {
    let real; try { real = realpathSync(dir); } catch { return; }
    if (out.has(real)) return;
    let pj; try { pj = JSON.parse(readFileSync(join(real, 'package.json'), 'utf8')); } catch { return; }
    if (!pj.name || !pj.version) return;
    out.set(real, { name: pj.name, version: pj.version });
    walk(join(real, 'node_modules'));
  };
  walk(join(root, 'node_modules'));
  return out;
}

// 1. Vulnerabilities, normalized to npm audit's shape: { name, severity, range, via: [advisory], fixAvailable }
const SEVERITY = ['info', 'low', 'moderate', 'high', 'critical'];
let report;
if (pm === 'npm') {
  step('Running npm audit...');
  const res = spawnSync('npm', ['audit', '--json'], { cwd: root, encoding: 'utf8', maxBuffer: 1 << 28, shell: process.platform === 'win32' });
  try { report = JSON.parse(res.stdout); } catch { die('npm audit failed:\n' + res.stderr); }
  if (report.error) die(`npm audit failed: ${report.error.summary || report.error.code}`);
} else {
  // Same advisory database npm audit and bun audit use, queried with the versions actually installed
  const installed = [...installedPackages().values()];
  step(`Checking ${installed.length} installed packages against the npm advisory database...`);
  const query = {};
  for (const { name, version } of installed) (query[name] ??= new Set()).add(version);
  let found;
  try {
    const r = await fetch('https://registry.npmjs.org/-/npm/v1/security/advisories/bulk', {
      method: 'POST', headers: { 'content-type': 'application/json' },
      body: JSON.stringify(Object.fromEntries(Object.entries(query).map(([n, v]) => [n, [...v]]))),
    });
    if (!r.ok) throw new Error(`HTTP ${r.status}`);
    found = await r.json();
  } catch (e) { die(`Could not reach the npm advisory database: ${e.message}`); }
  report = { vulnerabilities: {} };
  for (const [name, advisories] of Object.entries(found)) {
    const hits = advisories.filter((a) => [...query[name]].some((v) => semver.satisfies(v, a.vulnerable_versions, { includePrerelease: true })));
    if (!hits.length) continue;
    report.vulnerabilities[name] = {
      name, installed: [...query[name]], via: hits.map((a) => ({ title: a.title, url: a.url, severity: a.severity, range: a.vulnerable_versions })),
      severity: hits.map((a) => a.severity).sort((x, y) => SEVERITY.indexOf(y) - SEVERITY.indexOf(x))[0],
      range: [...new Set(hits.map((a) => a.vulnerable_versions))].join(' || '),
    };
  }
}

// 2. Package-level reachability: which installed package dirs get imported, starting from your code
const EXT = new Set(['.js', '.mjs', '.cjs', '.jsx', '.ts', '.tsx', '.mts', '.cts', '.vue', '.svelte']);
const SKIP = new Set(['node_modules', '.git']);
const BUILTIN = new Set(builtinModules);
const RE = /(?:require|import)\s*\(\s*['"]([^'"\n]+)['"]|(?:import|export)\s[^'";]*?from\s*['"]([^'"\n]+)['"]|import\s*['"]([^'"\n]+)['"]/g;

function* files(dir) {
  let entries; try { entries = readdirSync(dir, { withFileTypes: true }); } catch { return; }
  for (const e of entries) {
    if (SKIP.has(e.name)) continue;
    const p = join(dir, e.name);
    if (e.isDirectory()) yield* files(p);
    else if (EXT.has(extname(e.name)) && !e.name.endsWith('.d.ts')) yield p;
  }
}
const pkgName = (s) => s.split('/').slice(0, s.startsWith('@') ? 2 : 1).join('/');
const posix = (p) => p.split(sep).join('/');
const key = (p) => posix(relative(root, p));
const read = (f) => { try { return readFileSync(f, 'utf8'); } catch { return ''; } };

function resolvePkg(name, fromDir) {
  for (let d = fromDir; ; d = dirname(d)) {
    const c = join(d, 'node_modules', name);
    if (existsSync(join(c, 'package.json'))) return realpathSync(c);
    if (d === root || dirname(d) === d) return null;
  }
}

// Test files and build/lint config don't ship with your app
const TEST = /(^|\/)(__tests__|__mocks__|tests?|spec|e2e|cypress)\/|\.(spec|test|cy|stories)\.[cm]?[jt]sx?$/;
const TOOLING = /(^|\/)([^/]*\.config|\.[^/]*rc)\.[cm]?[jt]s$/;
// Auto-imports (Nuxt's .nuxt/imports.d.ts, unplugin-auto-import's auto-imports.d.ts): functions your code
// calls with no import line. Each becomes an import, so both the import walk and the call graph follow it.
const reEsc = (x) => x.replace(/[$.*+?^(){}|[\]\\]/g, '\\$&');
const nuxtApp = (() => { try { return join(realpathSync(join(root, 'node_modules', 'nuxt')), 'dist', 'app'); } catch { return null; } })();
function autoTarget(spec) { // -> { spec Jelly can resolve, pkg } or null for your own files and unknown aliases
  if (spec === '#app' || spec.startsWith('#app/')) {
    const base = join(nuxtApp || '', spec.slice(5));
    const file = nuxtApp && [`${base}.js`, `${base}.mjs`, join(base, 'index.js')].find(existsSync);
    return file ? { spec: file, pkg: 'nuxt' } : null;
  }
  return /^[.#/~@]\//.test(spec) || /^[.#/~]/.test(spec) ? null : { spec, pkg: pkgName(spec) };
}
const isNuxt = ['nuxt.config.ts', 'nuxt.config.js', 'nuxt.config.mjs'].some(has);
// --prepare: generate .nuxt (the auto-import list) with the project's own nuxi. Opt-in: it loads your nuxt.config and modules
if (isNuxt && process.argv.includes('--prepare')) {
  step('Running nuxi prepare...');
  const r = spawnSync('npx', ['--no-install', 'nuxi', 'prepare'], { cwd: root, encoding: 'utf8', shell: process.platform === 'win32' });
  if (r.status !== 0) die(`nuxi prepare failed:\n${(r.stderr || r.stdout || '').trim().split('\n').slice(-5).join('\n')}`);
}
const AUTO = new Map(); // local name -> { spec, pkg, imported }
for (const f of ['.nuxt/imports.d.ts', 'auto-imports.d.ts', 'src/auto-imports.d.ts', 'types/auto-imports.d.ts']) {
  const src = read(join(root, f));
  for (const m of src.matchAll(/export\s*\{([^}]*)\}\s*from\s*['"]([^'"]+)['"]/g)) {
    const t = autoTarget(m[2]);
    if (t) for (const part of m[1].split(',')) {
      const [imported, local] = part.trim().split(/\s+as\s+/);
      if (imported) AUTO.set(local || imported, { ...t, imported });
    }
  }
  for (const m of src.matchAll(/const\s+([\w$]+)\s*:\s*typeof\s+import\(\s*['"]([^'"]+)['"]\s*\)(?:\[\s*['"]([\w$]+)['"]\s*\])?/g)) {
    const t = autoTarget(m[2]);
    if (t) AUTO.set(m[1], { ...t, imported: m[3] || 'default' });
  }
}
const AUTO_RE = AUTO.size && new RegExp(`(?<![\\w$.])(${[...AUTO.keys()].map(reEsc).join('|')})\\s*\\(`, 'g');
function autoUsed(src) { // auto-imported names this file calls and doesn't declare or import itself
  if (!AUTO_RE) return [];
  const names = new Set([...src.matchAll(AUTO_RE)].map((m) => m[1]));
  return [...names].filter((n) => !new RegExp( // a real import { n } / import n from, or a local declaration of n
    `\\bimport\\s+(?:[\\w$]+\\s*,\\s*)?\\{[^}]*(?<![\\w$])${reEsc(n)}(?![\\w$])[^}]*\\}\\s*from|\\bimport\\s+${reEsc(n)}\\s+from|\\b(?:const|let|var|function)\\s+${reEsc(n)}\\b`).test(src));
}
const notes = [];
if (!has('.nuxt') && isNuxt) {
  notes.push('Nuxt project without .nuxt/, so calls to auto-imported functions are not followed. Rerun with --prepare (runs nuxi prepare, which loads your nuxt.config) or run `npx nuxi prepare` first.');
}

// Package graph: which installed packages import which, and which of your files import each package directly
const edges = new Map();       // package key -> Set(package keys it imports)
const importersOf = new Map(); // package key -> Set(your files that import it directly)
const add = (m, k, v) => (m.get(k) ?? m.set(k, new Set()).get(k)).add(v);
const queue = [], scanned = new Set();
function scan(file, fromPkg) {
  const src = read(file);
  const specs = [...src.matchAll(RE)].map((m) => m[1] || m[2] || m[3]);
  if (!fromPkg) for (const n of autoUsed(src)) specs.push(AUTO.get(n).pkg);
  for (const spec of specs) {
    if (/^[./#]/.test(spec) || spec.startsWith('node:') || BUILTIN.has(spec) || BUILTIN.has(pkgName(spec))) continue;
    const dir = resolvePkg(pkgName(spec), dirname(file));
    if (!dir) continue;
    const k = key(dir);
    if (fromPkg) add(edges, fromPkg, k); else add(importersOf, k, file);
    if (!scanned.has(k)) { scanned.add(k); queue.push(dir); }
  }
}
// Your source files: git's view (respects .gitignore, so dist/ and build output are skipped), else a plain walk
const git = spawnSync('git', ['ls-files', '-co', '--exclude-standard', '-z'], { cwd: root, encoding: 'utf8', maxBuffer: 1 << 28 });
const sourceFiles = git.status === 0
  ? git.stdout.split('\0').filter((f) => f && EXT.has(extname(f)) && !f.endsWith('.d.ts') && !f.includes('node_modules/')).map((f) => join(root, f)).filter(existsSync)
  : [...files(root)];
for (const f of sourceFiles) scan(f, null);
while (queue.length) { // a package's own tests (shipped by mistake) never run in your app
  const dir = queue.shift();
  for (const f of files(dir)) if (!TEST.test(posix(relative(dir, f)))) scan(f, key(dir));
}

// Each of your files is app code, a test, or build/lint config (tests and config don't ship with your app)
const kind = (f) => (TOOLING.test(key(f)) ? 'config' : TEST.test(key(f)) ? 'test' : 'app');
// Walk the graph from every package your files import, app code first, so the path shown is an app path when one exists
const reached = new Map(); // package key -> import chain [your file, package, ..., package]
const usedBy = new Map();  // package key -> Set(your files whose imports lead to it)
const pkgCache = new Map();
const pkgAt = (k) => pkgCache.get(k) ?? pkgCache.set(k, (() => { try { return JSON.parse(read(join(root, k, 'package.json'))); } catch { return {}; } })()).get(k);
const label = (k) => pkgAt(k).name || k.split('node_modules/').pop(); // Jelly matches packages by this name
for (const want of ['app', 'test', 'config']) {
  for (const [top, fs] of importersOf) {
    const mine = [...fs].filter((f) => kind(f) === want);
    if (!mine.length) continue;
    const seen = new Set([top]), q = [[top, [key(mine[0]), label(top)]]];
    while (q.length) {
      const [k, chain] = q.shift();
      for (const f of mine) add(usedBy, k, f);
      if (!reached.has(k)) reached.set(k, chain);
      for (const d of edges.get(k) || []) if (!seen.has(d)) { seen.add(d); q.push([d, [...chain, label(d)]]); }
    }
  }
}

// 3. Vulnerable functions, from the commits that fixed each advisory
// Cache: a commit never changes, so its result is kept forever; an advisory can gain references, so 7 days.
// Only successful lookups are cached. --no-cache skips it.
const CACHE = process.argv.includes('--no-cache') ? null : join(process.env.XDG_CACHE_HOME || join(homedir(), '.cache'), 'vulnreach');
async function cached(name, maxAgeDays, compute) {
  const file = CACHE && join(CACHE, name.replace(/[^\w.-]/g, '_') + '.json');
  if (file) try {
    const { at, value } = JSON.parse(readFileSync(file, 'utf8'));
    if (Date.now() - at < maxAgeDays * 864e5) return value;
  } catch {}
  const value = await compute();
  if (file && value != null) try { mkdirSync(CACHE, { recursive: true }); writeFileSync(file, JSON.stringify({ at: Date.now(), value })); } catch {}
  return value;
}
let token = process.env.GITHUB_TOKEN || process.env.GH_TOKEN;
if (!token) token = spawnSync('gh', ['auth', 'token'], { encoding: 'utf8' }).stdout?.trim() || undefined;
let rateLimited = 0;
const advisoryInfo = (a) => cached(`advisory-v2-${String(a.url).split('/').pop()}`, 7, async () => {
  const id = String(a.url).split('/').pop();
  try {
    const r = await fetch(`https://api.github.com/advisories/${id}`, { headers: token ? { authorization: `Bearer ${token}` } : {} });
    if (r.status === 403 || r.status === 429) rateLimited++;
    if (!r.ok) return null; // rate-limited (60/h without a token) or offline
    const j = await r.json();
    // ponytail: first 3 commits; advisories often list the same fix backported to many branches
    const commits = [...new Set((j.references || []).filter((u) => /github\.com\/[^/]+\/[^/]+\/(pull\/\d+\/)?commits?\/[0-9a-f]{7,40}/.test(u)))].slice(0, 3);
    return { commits, text: `${j.summary || ''}\n${j.description || ''}` };
  } catch { return null; }
});
const fixCommits = async (a) => (await advisoryInfo(a))?.commits ?? null;

const commitCache = new Map();
const fixed = (u) => commitCache.get(u) ?? commitCache.set(u, (async () => {
  const value = await cached(`commit-${u.split('/').slice(3).join('-')}`, Infinity,
    async () => { const m = await fixedFunctions(u).catch(() => null); return m && Object.fromEntries([...m].map(([f, n]) => [f, [...n]])); });
  return new Map(Object.entries(value || {}).map(([f, n]) => [f, new Set(n)]));
})()).get(u);

// Find the named functions in the installed copy of the package -> Jelly locations
function locate(pkgDir, file, names) {
  const targets = file && existsSync(join(pkgDir, file)) ? [file] : [...files(pkgDir)].map((f) => posix(relative(pkgDir, f)));
  const out = [];
  for (const t of targets) {
    const src = read(join(pkgDir, t));
    if (![...names].some((n) => src.includes(n))) continue;
    let ast; try { ast = parse(src, PARSE_OPTS); } catch { continue; }
    eachFunction(ast, (n, name) => names.has(name) && out.push({ name, filename: t, start: n.loc.start, end: n.loc.end }));
  }
  return out;
}

// Fallback when no fix commit helps: npm diff between your installed version and the lowest fixed release.
// The diff's old side is your installed code, so changed lines map straight onto functions you have.
const versionsOf = new Map();
const registryVersions = (name) => versionsOf.get(name) ?? versionsOf.set(name,
  fetch(`https://registry.npmjs.org/${name.replace('/', '%2f')}`, { headers: { accept: 'application/vnd.npm.install-v1+json' } })
    .then((r) => (r.ok ? r.json() : null)).then((j) => Object.keys(j?.versions || {})).catch(() => [])).get(name);
const sh = (cmd, args) => new Promise((done) => {
  const child = spawn(cmd, args, { cwd: tmpdir(), shell: process.platform === 'win32' });
  let out = '';
  child.stdout.on('data', (d) => { out += d; });
  child.on('close', (code) => done({ code, out }));
  child.on('error', () => done({ code: -1, out }));
});
// Lowest released version above the installed one that none of the given vulnerable ranges include
async function firstFixed(name, installed, ranges) {
  if (!installed || !ranges.every((r) => semver.validRange(r))) return null;
  return (await registryVersions(name)).filter((x) => !semver.prerelease(x) && semver.gt(x, installed)
    && !ranges.some((r) => semver.satisfies(x, r, { includePrerelease: true }))).sort(semver.compare)[0] || null;
}
async function versionDiffTargets(name, node, range) {
  const installed = pkgAt(node).version;
  const fixed = await firstFixed(name, installed, [range]);
  // Across a major version (minor for 0.x) the diff is a rewrite, not a fix: every function looks changed
  if (!fixed || semver.major(fixed) !== semver.major(installed) || (semver.major(installed) === 0 && semver.minor(fixed) !== semver.minor(installed))) return [];
  const byFile = await cached(`npmdiff-${name}-${installed}-${fixed}`, Infinity, async () => {
    const r = await sh('npm', ['diff', `--diff=${name}@${installed}`, `--diff=${name}@${fixed}`, '--diff-unified=0']);
    if (r.code !== 0) return null; // offline or registry error: not cached
    const m = versionDiffFunctions(r.out, (f) => read(join(root, node, f)));
    return Object.fromEntries([...m].map(([f, n]) => [f, [...n]]));
  });
  // ponytail: a version jump that changes over 40 functions says little about which one is vulnerable; treated as unknown
  if (!byFile || new Set(Object.values(byFile).flat()).size > 40) return [];
  return Object.entries(byFile).flatMap(([f, n]) => locate(join(root, node), f, new Set(n)));
}

step('Finding vulnerable functions...');
const SEV = { critical: 0, high: 1, moderate: 2, low: 3, info: 4 };
const vulns = await Promise.all(Object.values(report.vulnerabilities || {})
  .filter((v) => v.via.some((x) => typeof x === 'object')) // the package that actually has the advisory
  .map(async (v) => {
    const node = [...reached.keys()].find((k) => { // reached is ordered app paths first
      const p = pkgAt(k);
      return p.name === v.name && (!semver.validRange(v.range) || semver.satisfies(p.version, v.range, { includePrerelease: true }));
    });
    const installedVersion = (node && pkgAt(node).version) || (v.nodes?.[0] && pkgAt(v.nodes[0]).version) || v.installed?.[0] || null;
    const own = v.via.filter((x) => typeof x === 'object');
    const fixedIn = await firstFixed(v.name, installedVersion, own.map((a) => a.range));
    const advisories = await Promise.all(own.map(async (a0) => {
      const a = { ...a0, fixedIn: await firstFixed(v.name, installedVersion, [a0.range]) };
      if (!node) return { ...a, status: 0 };
      const commits = await fixCommits(a);
      let targets = [], functionsFrom = 'fix commit';
      for (const c of commits || []) for (const [file, names] of await fixed(c)) targets.push(...locate(join(root, node), file, names));
      if (!targets.length) { targets = await versionDiffTargets(v.name, node, a.range); functionsFrom = 'version diff'; }
      if (!targets.length) { // a guess, and labeled as one
        const names = namesFromText((await advisoryInfo(a))?.text || a.title, v.name);
        if (names.size) { targets = locate(join(root, node), null, names); functionsFrom = 'advisory text'; }
      }
      const uniq = [...new Map(targets.map((t) => [`${t.filename}:${t.start.line}:${t.start.column}`, t])).values()];
      return { ...a, commits, targets: uniq, functionsFrom: uniq.length ? functionsFrom : null, status: 1, stacks: [] };
    }));
    return { ...v, node, chain: node && reached.get(node), advisories, installedVersion, fixedIn };
  }));

// 4. Call graph: does any call in your code reach a vulnerable function?
let mirrorDir;
// Jelly only analyzes files under its base dir, and it follows the node_modules link to the real folder
const commonDir = (a, b) => { while (dirname(a) !== a && !(b + sep).startsWith(a + sep)) a = dirname(a); return a; };
function scriptOnly(src) { // blank everything outside <script> blocks, keeping line numbers
  const lines = src.split('\n').map(() => '');
  for (const m of src.matchAll(/(<script\b[^>]*>)([\s\S]*?)<\/script>/g)) {
    const first = src.slice(0, m.index).split('\n').length - 1;
    m[2].split('\n').forEach((l, i) => { lines[first + i] = l; });
  }
  return lines.join('\n');
}
// Only your app files are analyzed; a package reached only from tests or config can't run in production
if (rateLimited) notes.push(`GitHub's rate limit was hit, so ${rateLimited} advisories weren't checked for vulnerable functions. Set GITHUB_TOKEN or run \`gh auth login\`.`);
const toAnalyze = [];
for (const v of vulns) {
  if (!v.node) continue;
  const users = [...(usedBy.get(v.node) || [])];
  v.entries = users.filter((f) => kind(f) === 'app');
  if (!v.entries.length) {
    const tests = users.filter((f) => kind(f) === 'test'), config = users.filter((f) => kind(f) === 'config').map(key);
    v.tooling = [...config, ...(tests.length ? [`${tests.length} test file${tests.length > 1 ? 's' : ''}`] : [])].join(', ');
  } else if (v.advisories.some((a) => a.targets?.length)) toAnalyze.push(v);
}
if (toAnalyze.length) {
  // Jelly needs your code and node_modules under one base folder; on Windows the temp folder can be on another
  // drive (C: vs D:), so then the analysis copy goes in node_modules/.cache like other tools' caches
  const sameDrive = parsePath(tmpdir()).root.toLowerCase() === parsePath(root).root.toLowerCase();
  const tmpBase = sameDrive ? tmpdir() : join(root, 'node_modules', '.cache');
  mkdirSync(tmpBase, { recursive: true });
  const tmp = mkdtempSync(join(tmpBase, 'vulnreach-'));
  // Jelly reads JS/TS only, so analyze a mirror of your sources: .vue files become .vue.ts holding just their
  // <script> blocks, padded so line numbers stay the same. node_modules is linked, not copied.
  const mirror = join(realpathSync(tmp), 'src');
  const mirrored = new Map(sourceFiles.map((f) => {
    const rel = relative(root, f), vue = f.endsWith('.vue') || f.endsWith('.svelte');
    const out = join(mirror, vue ? `${rel}.ts` : rel);
    mkdirSync(dirname(out), { recursive: true });
    const code = vue ? scriptOnly(read(f)) : read(f);
    // auto-imports become real imports, added at the end so line numbers stay the same (imports are hoisted)
    const extra = autoUsed(code).map((n) => { const a = AUTO.get(n); return `import { ${a.imported} as ${n} } from ${JSON.stringify(a.spec)};`; });
    writeFileSync(out, extra.length ? `${code}\n${extra.join('\n')}\n` : code);
    return [f, out];
  }));
  writeFileSync(join(mirror, 'package.json'), read(join(root, 'package.json')));
  symlinkSync(join(root, 'node_modules'), join(mirror, 'node_modules'), 'junction');
  mirrorDir = mirror;
  const jelly = join(dirname(createRequire(import.meta.url).resolve('@cs-au-dk/jelly/package.json')), 'lib/main.js');
  const base = commonDir(mirror, realpathSync(join(root, 'node_modules')));
  // One small run per vulnerable package: only your files that import its path, only the packages on that path.
  // ponytail: a call reaching the vulnerable code through an unrelated package's callback is missed
  // ponytail: up to 4 runs at once (each needs up to ~1-2 GB on big projects); raise if machines have more memory
  const runOne = (v, i) => new Promise((done) => {
    const input = v.advisories.flatMap((a) => (a.targets || []).map((t) => ({
      npm: { name: v.name, url: a.url, range: v.range },
      loc: { filename: t.filename.split('/').join(sep), start: { line: t.start.line, column: t.start.column }, end: { line: t.end.line, column: t.end.column } },
    })));
    const vFile = join(tmp, `v${i}.json`), csFile = join(tmp, `cs${i}.json`);
    writeFileSync(vFile, JSON.stringify(input));
    const child = spawn(process.execPath, ['--max-old-space-size=8192', jelly, '-b', base, '-v', vFile, '--callstacks-json', csFile,
      '--no-print-progress', '--no-tty', '-l', 'warn', '-i', '120', '--ignore-unresolved', '--include-packages', ...v.chain.slice(1),
      '--', ...v.entries.map((f) => mirrored.get(f))], { cwd: mirror });
    let out = '';
    child.stdout.on('data', (d) => { out += d; });
    child.stderr.on('data', (d) => { out += d; });
    child.on('close', (code) => {
      try {
        for (const { vulnerability, paths } of JSON.parse(readFileSync(csFile, 'utf8'))) {
          // each Jelly result is for one vulnerable function (its location), so every stack knows which function it reaches
          const l = vulnerability.loc;
          for (const a of v.advisories) if (a.url === vulnerability.npm?.url) {
            const t = (a.targets || []).find((x) => x.filename === posix(l?.filename || '') && x.start.line === l.start?.line && x.start.column === l.start?.column);
            a.status = 2;
            a.stacks.push(...paths.stacks.map((st) => ({ st, fn: t?.name })));
          }
        }
      } catch {
        v.jellyError = /heap out of memory/.test(out) ? 'out of memory (too large for the call graph)'
          : out.split('\n').find((l) => /error/i.test(l))?.trim() || `exit ${code}`;
      }
      // Jelly stops at the time limit and writes what it found so far: say so instead of looking complete
      if (/Time limit reached/.test(out)) v.jellyError = 'timed out after 120s, so a call may have been missed';
      done();
    });
  });
  let next = 0, finished = 0;
  const worker = async () => {
    while (next < toAnalyze.length) {
      const i = next++;
      await runOne(toAnalyze[i], i);
      step(`Call graph ${++finished}/${toAnalyze.length}: ${toAnalyze[i].chain.slice(1).join(' → ')}`);
    }
  };
  await Promise.all(Array.from({ length: Math.min(4, toAnalyze.length) }, worker));
  rmSync(tmp, { recursive: true, force: true });
}
// Turn call stacks into call sites: your file:line -> packages passed through -> vulnerable functions
const realFile = (f) => { // map mirror paths back to your files
  const abs = resolve(root, f);
  if (!mirrorDir || !abs.startsWith(mirrorDir + sep)) return abs;
  const back = join(root, relative(mirrorDir, abs));
  return /\.(vue|svelte)\.ts$/.test(back) ? back.slice(0, -3) : back;
};
const srcLine = (fr) => read(realFile(fr.sourceLocation.filename)).split('\n')[fr.sourceLocation.start.line - 1] || '';
for (const v of vulns) {
  const sites = new Map(); // "file:line" -> { file, line, via, functions }
  for (const a of v.advisories) {
    const fns = [...new Set((a.targets || []).map((t) => t.name))];
    a.calls = [];
    if (a.status === 2) {
      const seen = new Map();
      for (const { st, fn } of [...a.stacks].sort((x, y) => x.st.length - y.st.length)) {
        if (/\brequire\s*\(|^\s*import\b/.test(srcLine(st[0]))) continue; // loading a module is not calling it
        if (st[0].sourceLocation.start.line > read(realFile(st[0].sourceLocation.filename)).split('\n').length) continue; // an import we added for an auto-import
        const file = key(realFile(st[0].sourceLocation.filename)), line = st[0].sourceLocation.start.line, k = `${file}:${line}`;
        const via = [...new Set(st.slice(1).map((fr) => fr.package))].filter((p) => p !== st[0].package && p !== v.name);
        const site = seen.get(k) ?? seen.set(k, { file, line, via, functions: [] }).get(k); // via: shortest path
        for (const f of fn ? [fn] : fns) if (!site.functions.includes(f)) site.functions.push(f);
      }
      a.calls = [...seen.values()];
      if (!a.calls.length) a.status = 1; // only reached by loading the module
      for (const c of a.calls) {
        const k = `${c.file}:${c.line}`, site = sites.get(k) ?? sites.set(k, { ...c, functions: [] }).get(k);
        site.functions = [...new Set([...site.functions, ...c.functions])];
      }
    }
    if (a.status === 1) a.reason = v.tooling ? `only used by ${v.tooling}, not your app code`
      : !fns.length ? (a.commits === null ? 'could not read the advisory (set GITHUB_TOKEN or log in with `gh`)'
        : 'could not tell which functions are vulnerable (no usable fix commit or version diff)')
      : v.jellyError ? `call analysis failed: ${v.jellyError}`
      : `no call to ${fns.map((f) => `${f}()`).join(', ')} found${a.functionsFrom === 'advisory text' ? ' (functions guessed from the advisory text)' : ''}`;
  }
  v.calls = [...sites.values()];
  v.status = Math.max(...v.advisories.map((a) => a.status));
}
const idOf = (a) => String(a.url).split('/').pop();
const STATUS = ['not-reachable', 'imported', 'called'];
const STATUS_RANK = Object.fromEntries(STATUS.map((x, i) => [x, i]));

// .vulnreachignore: accepted risks, one per line: <GHSA id or package> [until YYYY-MM-DD] [# reason]
const ignored = [];
for (const line of read(join(root, '.vulnreachignore')).split('\n')) {
  const [rule, reason = ''] = line.split('#').map((x) => x.trim());
  if (!rule) continue;
  const [target, , until] = rule.split(/\s+/);
  const today = new Date().toISOString().slice(0, 10);
  if (until && until < today) { notes.push(`.vulnreachignore: ${target} expired on ${until}, so it counts again.`); continue; }
  for (const v of vulns) for (const a of v.advisories) {
    if (target === idOf(a) || target === v.name) a.ignored = `${reason || 'no reason given'}${until ? `, until ${until}` : ''}`;
  }
}
for (let i = vulns.length - 1; i >= 0; i--) {
  const v = vulns[i], open = v.advisories.filter((a) => !a.ignored);
  if (!open.length) { ignored.push(v); vulns.splice(i, 1); continue; }
  if (open.length < v.advisories.length) v.status = Math.max(...open.map((a) => a.status));
}

// --baseline <file from an earlier --json run>: only findings that are new compared to it fail the run
const baselineFile = arg('--baseline');
const baseline = new Map(); // "package|advisory" -> { status, files }
if (baselineFile) {
  let old; try { old = JSON.parse(read(resolve(root, baselineFile))); } catch { die(`Can't read baseline ${baselineFile}: run \`npx vulnreach --json > ${baselineFile}\` to create it.`); }
  for (const p of old.packages || []) for (const a of p.advisories || []) {
    baseline.set(`${p.name}|${a.id}`, { status: STATUS_RANK[a.status] ?? 0, files: new Set((a.calls || []).map((c) => c.file)) });
  }
}
for (const v of vulns) for (const a of v.advisories) {
  const b = baseline.get(`${v.name}|${idOf(a)}`);
  a.isNew = !baselineFile ? true : !b || a.status > b.status || (a.status === 2 && a.calls.some((c) => !b.files.has(c.file)));
}

// Hint for call sites in files nothing else imports: an entry point, or dead code
// ponytail: matches import paths by file name only; framework folders and .vue/.svelte are never flagged
const referenced = new Set();
for (const f of sourceFiles) for (const m of read(f).matchAll(RE)) {
  const spec = m[1] || m[2] || m[3];
  if (/^[./~@#]/.test(spec)) { const parts = spec.replace(/\.[cm]?[jt]sx?$|\.vue$/, '').split('/'); referenced.add(parts.at(-1) === 'index' ? parts.at(-2) : parts.at(-1)); }
}
const FRAMEWORK = /(^|\/)(pages|layouts|components|plugins|middleware|server|api|routes|composables|utils|stores)\//;
const mainFiles = new Set(Object.values(pkgAt('.') || {}).flatMap((x) => (typeof x === 'string' ? [x] : [])).map((x) => x.replace(/^\.\//, '')));
for (const v of vulns) for (const c of v.calls) {
  const base = c.file.split('/').pop().replace(/\.[^.]+$/, ''), name = base === 'index' ? c.file.split('/').at(-2) : base;
  c.fileNotImported = !referenced.has(name) && !FRAMEWORK.test(c.file) && !/\.(vue|svelte)$/.test(c.file) && !mainFiles.has(c.file);
}

vulns.sort((a, b) => b.status - a.status || SEV[a.severity] - SEV[b.severity]);
// Fix suggestion -> { cmd, note }. Checked against the fixed version, version pins in package.json, and whether the
// package is a direct dependency, instead of repeating the package manager's suggestion blindly
const pj = pkgAt('.');
const isDirect = (n) => ['dependencies', 'devDependencies', 'optionalDependencies'].some((f) => pj[f]?.[n]);
function pinField(n) { // package.json field that pins n: "ws", "ws@8", "a>ws" (pnpm), "**/ws" or "a/ws" (yarn), nested (npm)
  const matches = (k) => { k = k.replace(/^\*\*\//, '').split('>').pop(); return k === n || k.startsWith(`${n}@`) || k.endsWith(`/${n}`); };
  const pinned = (o) => Object.entries(o || {}).some(([k, x]) => matches(k) || (x && typeof x === "object" && pinned(x)));
  return [['overrides', pj.overrides], ['resolutions', pj.resolutions], ['pnpm.overrides', pj.pnpm?.overrides]].find(([, o]) => pinned(o))?.[0];
}
function fixFor(v) {
  const n = v.name, to = v.fixedIn, from = v.installedVersion;
  if (!to) return { cmd: null, note: 'no fixed version has been released yet' };
  const pin = pinField(n);
  if (pin) return { cmd: `change ${n} to ${to} in package.json "${pin}"`, note: `your pin keeps ${from}; ${pm} audit fix won't change it` };
  const override = { npm: 'overrides', bun: 'overrides', pnpm: 'pnpm.overrides', yarn: 'resolutions' }[pm];
  const major = from && semver.major(to) > semver.major(from) ? `major jump ${from} → ${to}: packages that use ${n} may break. ` : '';
  const pinIt = { cmd: `add "${n}": "^${to}" to package.json "${override}"`, note: `${major}its dependents don't allow ${to} yet; test after` };
  if (isDirect(n)) {
    const add = { npm: 'npm install', pnpm: 'pnpm add', bun: 'bun add', yarn: has('.yarnrc.yml') ? 'yarn up' : 'yarn upgrade' }[pm];
    return { cmd: `${add} ${n}@^${to}`, note: semver.major(to) > semver.major(from) ? `major upgrade ${from} → ${to}: check its changelog` : '' };
  }
  if (pm === 'npm') {
    const fa = v.fixAvailable;
    if (fa === true) return { cmd: 'npm audit fix', note: `updates ${n} ${from} → ${to} or later` };
    if (fa?.name) { // npm wants to change a direct dependency; say exactly how, and offer the override instead
      const cur = pkgAt(join('node_modules', fa.name)).version;
      const kind = cur && semver.valid(fa.version) && semver.lt(fa.version, cur) ? 'downgrade' : 'upgrade';
      return { cmd: pinIt.cmd, note: `${major}npm audit fix --force would ${kind} ${fa.name} ${cur || ''} → ${fa.version}${fa.isSemVerMajor ? ' (breaking)' : ''}; the override changes only ${n}. Test after` };
    }
    return pinIt;
  }
  if (pm === 'yarn' && !has('.yarnrc.yml')) return { cmd: pinIt.cmd, note: `${major}yarn 1 has no command to update an indirect dependency; test after` };
  return { cmd: { pnpm: 'pnpm audit --fix', bun: 'bun audit fix', yarn: `yarn up -R ${n}` }[pm], note: `needs ${n} ${to} or later; if it's blocked, ${pinIt.cmd}` };
}
const fixText = (v) => fixFor(v).cmd;
const count = (s) => vulns.filter((v) => v.status === s).length;
// npm audit also lists packages with no advisory of their own that only depend on a vulnerable one
const auditTotal = Object.keys(report.vulnerabilities || {}).length, dependents = auditTotal - vulns.length;
// --fail-on: what makes the exit code 1. called = only vulnerable calls; imported (default) = calls or imports; none = never
const failOn = arg('--fail-on') || 'imported';
if (!['called', 'imported', 'none'].includes(failOn)) die(`Unknown --fail-on ${failOn}. Use called, imported or none.`);
const failing = vulns.filter((v) => v.advisories.some((a) => a.isNew && !a.ignored && a.status >= (failOn === 'called' ? 2 : 1)));
const exitCode = failOn === 'none' ? 0 : failing.length ? 1 : 0;
// Exit codes are set, not forced: process.exit() can cut off large output that is still being written to a pipe
process.exitCode = exitCode;
// GitHub wants file paths from the repository root, not from the project folder (monorepos, working-directory)
const gitTop = spawnSync('git', ['rev-parse', '--show-toplevel'], { cwd: root, encoding: 'utf8' }).stdout?.trim();
const repoPath = (f) => (gitTop ? posix(relative(realpathSync(gitTop), join(realpathSync(root), f))) : f);

if (process.argv.includes('--sarif')) {
  // SARIF 2.1.0 for GitHub code scanning: one result per vulnerable call (error), one per import (warning)
  const score = { critical: '9.5', high: '8.0', moderate: '5.5', low: '3.0', info: '1.0' };
  const rules = new Map(), results = [];
  for (const v of vulns) for (const a of v.advisories) {
    if (!a.status) continue;
    const id = idOf(a);
    rules.set(id, { id, name: v.name, shortDescription: { text: a.title }, helpUri: a.url,
      properties: { 'security-severity': score[a.severity] || '5.0', tags: ['security', 'dependency'] } });
    const at = (file, line) => ({ physicalLocation: { artifactLocation: { uri: repoPath(file) }, region: { startLine: line } } });
    if (a.status === 2) for (const c of a.calls) {
      results.push({ ruleId: id, level: 'error', locations: [at(c.file, c.line)],
        message: { text: `Reaches vulnerable code in ${v.name}: ${c.functions.map((f) => `${f}()`).join(', ')}. ${a.title}` } });
    } else if (v.chain) {
      results.push({ ruleId: id, level: 'warning', locations: [at(v.chain[0], 1)],
        message: { text: `Imports ${v.name}, which has ${a.title}. ${a.reason || ''}`.trim() } });
    }
  }
  console.log(JSON.stringify({
    $schema: 'https://json.schemastore.org/sarif-2.1.0.json', version: '2.1.0',
    runs: [{ tool: { driver: { name: 'vulnreach', informationUri: 'https://github.com/mhaamads/vulnreach', rules: [...rules.values()] } }, results }],
  }, null, 2));
} else if (process.argv.includes('--json')) {
  console.log(JSON.stringify({
    notes,
    summary: { vulnerable: vulns.length, called: count(2), imported: count(1), notReachable: count(0), dependentsOnly: dependents, npmAuditTotal: auditTotal },
    packages: vulns.map((v) => ({
      name: v.name, severity: v.severity, vulnerableRange: v.range, status: STATUS[v.status],
      importPath: v.chain || null, installedVersion: v.installedVersion, fixedIn: v.fixedIn, fix: fixFor(v).cmd, fixNote: fixFor(v).note || null, calls: v.calls,
      advisories: v.advisories.map((a) => ({
        id: idOf(a), title: a.title, url: a.url, severity: a.severity, fixedIn: a.fixedIn,
        status: STATUS[a.status], ...(a.reason && { reason: a.reason }), functionsFrom: a.functionsFrom || null,
        ...(baselineFile && { new: a.isNew }), calls: a.calls,
      })),
    })),
    ignored: ignored.map((v) => ({ name: v.name, advisories: v.advisories.map((a) => ({ id: idOf(a), reason: a.ignored })) })),
  }, null, 2));
} else printText();

// On GitHub Actions: mark each vulnerable call on its line in the pull request, and add a table to the run summary
if (process.env.GITHUB_ACTIONS === 'true' && !process.argv.includes('--json') && !process.argv.includes('--sarif')) {
  const prop = (x) => String(x).replace(/%/g, '%25').replace(/\r/g, '%0D').replace(/\n/g, '%0A').replace(/:/g, '%3A').replace(/,/g, '%2C');
  const msg = (x) => String(x).replace(/%/g, '%25').replace(/\r/g, '%0D').replace(/\n/g, '%0A');
  for (const v of vulns.filter((x) => x.status === 2)) {
    const hit = v.advisories.filter((a) => a.status === 2);
    for (const c of v.calls.slice(0, 10)) {
      console.log(`::error file=${prop(repoPath(c.file))},line=${c.line},title=${prop(`vulnreach: ${v.name} (${v.severity})`)}::${msg(
        `This line reaches vulnerable code in ${v.name}: ${c.functions.map((f) => `${f}()`).join(', ')}\n${hit.map((a) => `${idOf(a)} ${a.title}`).join('\n')}${fixText(v) ? `\nFix: ${fixText(v)}` : ''}`)}`);
    }
  }
  if (process.env.GITHUB_STEP_SUMMARY) {
    const md = (x) => String(x).replace(/\|/g, '\\|');
    const rows = vulns.map((v) => `| ${['⚪ Not reachable', '🟡 Imported', '🔴 Called'][v.status]} | \`${v.name}\` | ${v.severity} | ${
      v.calls.length ? v.calls.slice(0, 3).map((c) => `\`${c.file}:${c.line}\``).join('<br>') : md(v.advisories.find((a) => a.reason)?.reason || (v.chain ? v.chain.join(' → ') : 'not imported'))} | ${md(fixText(v) || '')} |`);
    writeFileSync(process.env.GITHUB_STEP_SUMMARY, [
      '## vulnreach', '',
      `**${count(2)} called** · ${count(1)} imported · ${count(0)} not reachable (of ${vulns.length} vulnerable packages)`, '',
      ...(vulns.length ? ['| Status | Package | Severity | Where / why | Fix |', '|---|---|---|---|---|', ...rows] : ['No known vulnerabilities.']), '',
    ].join('\n'), { flag: 'a' });
  }
}

function printText() {
  if (!vulns.length) { console.log(color(32, ignored.length ? `No known vulnerabilities (${ignored.length} ignored by .vulnreachignore).` : 'No known vulnerabilities.')); return; }
  const LABEL = [color(90, 'NOT REACHABLE'), color('1;33', 'IMPORTED'), color('1;31', 'CALLED')];
  const SEVC = { critical: '1;31', high: 31, moderate: 33, low: 90, info: 90 };
  const dim = (x) => color(90, x);
  for (const v of vulns) {
    const isNew = baselineFile && v.advisories.some((a) => a.isNew && a.status) ? color('1;35', '  NEW') : '';
    console.log(`\n${LABEL[v.status]}  ${color(1, v.name)}  ${color(SEVC[v.severity], v.severity)}  ${dim(v.range)}${isNew}`);
    console.log(`  path   ${v.chain ? v.chain.join(' → ') : dim('nothing in your code imports it')}`);
    for (const [i, c] of v.calls.slice(0, 5).entries()) {
      console.log(`  ${i ? '      ' : color(31, 'calls ')} ${c.file}:${c.line}${c.via.length ? dim(` → ${c.via.join(' → ')}`) : ''} → ${c.functions.map((f) => `${f}()`).join(', ')}${c.fileNotImported ? dim('  (no other file imports this one: entry point or unused?)') : ''}`);
    }
    if (v.calls.length > 5) console.log(dim(`         +${v.calls.length - 5} more call sites (see --json)`));
    const reasons = new Set(v.advisories.map((a) => a.reason));
    const shared = reasons.size === 1 && v.advisories[0].reason;
    if (shared && v.status) console.log(`  note   ${dim(shared)}`);
    for (const a of v.advisories) {
      console.log(`  ${a.status === 2 ? color(31, '●') : dim('○')} ${dim(idOf(a))}  ${a.title}${dim(a.fixedIn ? `  · fixed in ${a.fixedIn}` : '  · no fix yet')}`);
      if (a.reason && v.status && !shared) console.log(dim(`                         ${a.reason}`));
    }
    const fix = fixFor(v);
    console.log(`  fix    ${fix.cmd || dim(fix.note)}`);
    if (fix.cmd && fix.note) console.log(dim(`         ${fix.note}`));
  }
  console.log(`\n${vulns.length} vulnerable packages: ${color('1;31', `${count(2)} called`)}, ${color('1;33', `${count(1)} imported`)}, ${count(0)} not reachable`);
  if (dependents > 0) console.log(dim(`npm audit shows ${auditTotal}: these ${vulns.length} plus ${dependents} that only depend on them and clear up once these are fixed.`));
  if (count(2)) console.log(dim('Calls come from a static call graph and can over-report. Check a path before acting on it.'));
  if (count(1)) console.log(dim('IMPORTED means no vulnerable call was found, not that the package is safe. Fix those too when you can.'));
  if (baselineFile) console.log(failing.length ? color('1;35', `${failing.length} package(s) with findings that are not in the baseline.`) : color(32, 'Nothing new compared to the baseline.'));
  if (ignored.length) console.log(dim(`Ignored by .vulnreachignore: ${ignored.map((v) => `${v.name} (${v.advisories[0].ignored})`).join(', ')}`));
  for (const n of notes) console.log(color(33, n));
}
