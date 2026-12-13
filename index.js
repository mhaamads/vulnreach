#!/usr/bin/env node
// Run at a project root. npm audit -> import walk (is the package loaded?) -> fix-commit diffs (which functions are vulnerable?)
// -> Jelly call graph (does your code call them, directly or through other packages?)
import { spawnSync } from 'node:child_process';
import { readFileSync, readdirSync, existsSync, writeFileSync, mkdtempSync, rmSync, mkdirSync, symlinkSync, realpathSync } from 'node:fs';
import { join, dirname, relative, extname, sep, resolve } from 'node:path';
import { builtinModules, createRequire } from 'node:module';
import { tmpdir, homedir } from 'node:os';
import { parse } from '@babel/parser';
import { fixedFunctions, eachFunction, PARSE_OPTS } from './fixdiff.js';

const root = process.cwd();
const die = (msg) => { console.error(msg); process.exit(2); };
if (!existsSync(join(root, 'package.json'))) die('No package.json here. Run this at the root of your project.');
if (!existsSync(join(root, 'node_modules'))) die('No node_modules here. Run `npm install` first.');
const tty = process.stdout.isTTY;
const color = (code, s) => (tty ? `\x1b[${code}m${s}\x1b[0m` : s);
const step = (s) => process.stderr.isTTY && process.stderr.write(color(90, `${s}\n`));

// 1. Vulnerabilities
step('Running npm audit...');
const res = spawnSync('npm', ['audit', '--json'], { cwd: root, encoding: 'utf8', maxBuffer: 1 << 28, shell: process.platform === 'win32' });
let report;
try { report = JSON.parse(res.stdout); } catch { die('npm audit failed:\n' + res.stderr); }
if (report.error) die(`npm audit failed: ${report.error.summary || report.error.code}`);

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
    if (existsSync(join(c, 'package.json'))) return c;
    if (d === root || dirname(d) === d) return null;
  }
}

// Test files and build/lint config don't ship with your app
const TEST = /(^|\/)(__tests__|__mocks__|tests?|spec|e2e|cypress)\/|\.(spec|test|cy|stories)\.[cm]?[jt]sx?$/;
const TOOLING = /(^|\/)([^/]*\.config|\.[^/]*rc)\.[cm]?[jt]s$/;
// Package graph: which installed packages import which, and which of your files import each package directly
const edges = new Map();       // package key -> Set(package keys it imports)
const importersOf = new Map(); // package key -> Set(your files that import it directly)
const add = (m, k, v) => (m.get(k) ?? m.set(k, new Set()).get(k)).add(v);
const queue = [], scanned = new Set();
function scan(file, fromPkg) {
  for (const m of read(file).matchAll(RE)) {
    const spec = m[1] || m[2] || m[3];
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
const label = (k) => k.split('node_modules/').pop();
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
async function fixCommits(a) {
  const id = String(a.url).split('/').pop();
  return cached(`advisory-${id}`, 7, async () => {
  try {
    const r = await fetch(`https://api.github.com/advisories/${id}`, { headers: token ? { authorization: `Bearer ${token}` } : {} });
    if (!r.ok) return null; // rate-limited (60/h without a token) or offline
    const refs = (await r.json()).references || [];
    // ponytail: first 3 commits; advisories often list the same fix backported to many branches
    return [...new Set(refs.filter((u) => /github\.com\/[^/]+\/[^/]+\/(pull\/\d+\/)?commits?\/[0-9a-f]{7,40}/.test(u)))].slice(0, 3);
  } catch { return null; }
  });
}
const commitCache = new Map();
const fixed = (u) => commitCache.get(u) ?? commitCache.set(u, (async () => {
  const value = await cached(`commit-${u.split('/').slice(3).join('-')}`, Infinity,
    async () => { const m = await fixedFunctions(u).catch(() => null); return m && Object.fromEntries([...m].map(([f, n]) => [f, [...n]])); });
  return new Map(Object.entries(value || {}).map(([f, n]) => [f, new Set(n)]));
})()).get(u);

// Find the named functions in the installed copy of the package -> Jelly locations
function locate(pkgDir, file, names) {
  const targets = existsSync(join(pkgDir, file)) ? [file] : [...files(pkgDir)].map((f) => posix(relative(pkgDir, f)));
  const out = [];
  for (const t of targets) {
    const src = read(join(pkgDir, t));
    if (![...names].some((n) => src.includes(n))) continue;
    let ast; try { ast = parse(src, PARSE_OPTS); } catch { continue; }
    eachFunction(ast, (n, name) => names.has(name) && out.push({ name, filename: t, start: n.loc.start, end: n.loc.end }));
  }
  return out;
}

step('Reading fix commits...');
const SEV = { critical: 0, high: 1, moderate: 2, low: 3, info: 4 };
const vulns = await Promise.all(Object.values(report.vulnerabilities || {})
  .filter((v) => v.via.some((x) => typeof x === 'object')) // the package that actually has the advisory
  .map(async (v) => {
    const node = (v.nodes || []).find((n) => reached.has(n));
    const advisories = await Promise.all(v.via.filter((x) => typeof x === 'object').map(async (a) => {
      if (!node) return { ...a, status: 0 };
      const commits = await fixCommits(a);
      const targets = [];
      for (const c of commits || []) for (const [file, names] of await fixed(c)) targets.push(...locate(join(root, node), file, names));
      const uniq = [...new Map(targets.map((t) => [`${t.filename}:${t.start.line}:${t.start.column}`, t])).values()];
      return { ...a, commits, targets: uniq, status: 1, stacks: [] };
    }));
    return { ...v, node, chain: node && reached.get(node), advisories };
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
  const tmp = mkdtempSync(join(tmpdir(), 'vulnreach-'));
  // Jelly reads JS/TS only, so analyze a mirror of your sources: .vue files become .vue.ts holding just their
  // <script> blocks, padded so line numbers stay the same. node_modules is linked, not copied.
  const mirror = join(realpathSync(tmp), 'src');
  const mirrored = new Map(sourceFiles.map((f) => {
    const rel = relative(root, f), vue = f.endsWith('.vue') || f.endsWith('.svelte');
    const out = join(mirror, vue ? `${rel}.ts` : rel);
    mkdirSync(dirname(out), { recursive: true });
    writeFileSync(out, vue ? scriptOnly(read(f)) : read(f));
    return [f, out];
  }));
  writeFileSync(join(mirror, 'package.json'), read(join(root, 'package.json')));
  symlinkSync(join(root, 'node_modules'), join(mirror, 'node_modules'), 'junction');
  mirrorDir = mirror;
  const jelly = join(dirname(createRequire(import.meta.url).resolve('@cs-au-dk/jelly/package.json')), 'lib/main.js');
  const base = commonDir(mirror, realpathSync(join(root, 'node_modules')));
  // One small run per vulnerable package: only your files that import its path, only the packages on that path.
  // ponytail: a call reaching the vulnerable code through an unrelated package's callback is missed
  for (const [i, v] of toAnalyze.entries()) {
    step(`Call graph ${i + 1}/${toAnalyze.length}: ${v.chain.slice(1).join(' → ')} (${v.entries.length} of your files)...`);
    const input = v.advisories.flatMap((a) => (a.targets || []).map((t) => ({
      npm: { name: v.name, url: a.url, range: v.range },
      loc: { filename: t.filename, start: { line: t.start.line, column: t.start.column }, end: { line: t.end.line, column: t.end.column } },
    })));
    writeFileSync(join(tmp, 'v.json'), JSON.stringify(input));
    rmSync(join(tmp, 'cs.json'), { force: true });
    const r = spawnSync(process.execPath, ['--max-old-space-size=8192', jelly, '-b', base, '-v', join(tmp, 'v.json'), '--callstacks-json', join(tmp, 'cs.json'),
      '--no-print-progress', '--no-tty', '-l', 'error', '-i', '120', '--ignore-unresolved', '--include-packages', ...v.chain.slice(1),
      '--', ...v.entries.map((f) => mirrored.get(f))], { cwd: mirror, encoding: 'utf8', maxBuffer: 1 << 28 });
    try {
      for (const { vulnerability, paths } of JSON.parse(readFileSync(join(tmp, 'cs.json'), 'utf8'))) {
        for (const a of v.advisories) if (a.url === vulnerability.npm?.url) { a.status = 2; a.stacks.push(...paths.stacks); }
      }
    } catch {
      const out = `${r.stderr}\n${r.stdout}`;
      v.jellyError = /heap out of memory/.test(out) ? 'out of memory (too large for the call graph)'
        : out.split('\n').find((l) => /error/i.test(l))?.trim() || `exit ${r.status}`;
    }
  }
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
      for (const st of [...a.stacks].sort((x, y) => x.length - y.length)) {
        if (/\brequire\s*\(|^\s*import\b/.test(srcLine(st[0]))) continue; // loading a module is not calling it
        const file = key(realFile(st[0].sourceLocation.filename)), line = st[0].sourceLocation.start.line, k = `${file}:${line}`;
        if (seen.has(k)) continue;
        const via = [...new Set(st.slice(1).map((fr) => fr.package))].filter((p) => p !== st[0].package && p !== v.name);
        seen.set(k, { file, line, via, functions: fns });
      }
      a.calls = [...seen.values()];
      if (!a.calls.length) a.status = 1; // only reached by loading the module
      for (const c of a.calls) {
        const k = `${c.file}:${c.line}`, site = sites.get(k) ?? sites.set(k, { ...c, functions: [] }).get(k);
        site.functions = [...new Set([...site.functions, ...c.functions])];
      }
    }
    if (a.status === 1) a.reason = v.tooling ? `only used by ${v.tooling}, not your app code`
      : a.commits === null ? 'could not read the advisory (set GITHUB_TOKEN or log in with `gh`)'
      : !a.commits.length ? 'no fix commit linked, so the vulnerable function is unknown'
      : !fns.length ? 'the fixed functions were not found in your installed version'
      : v.jellyError ? `call analysis failed: ${v.jellyError}`
      : `${fns.map((f) => `${f}()`).join(', ')} never called`;
  }
  v.calls = [...sites.values()];
  v.status = Math.max(...v.advisories.map((a) => a.status));
}
vulns.sort((a, b) => b.status - a.status || SEV[a.severity] - SEV[b.severity]);
const STATUS = ['not-reachable', 'imported', 'called'];
const fixText = (v) => !v.fixAvailable ? null : v.fixAvailable === true ? 'npm audit fix' : `upgrade ${v.fixAvailable.name} to ${v.fixAvailable.version}`;
const count = (s) => vulns.filter((v) => v.status === s).length;
// npm audit also lists packages with no advisory of their own that only depend on a vulnerable one
const auditTotal = Object.keys(report.vulnerabilities || {}).length, dependents = auditTotal - vulns.length;
const exitCode = count(2) || count(1) ? 1 : 0;

// 5a. JSON report
if (process.argv.includes('--json')) {
  console.log(JSON.stringify({
    summary: { vulnerable: vulns.length, called: count(2), imported: count(1), notReachable: count(0), dependentsOnly: dependents, npmAuditTotal: auditTotal },
    packages: vulns.map((v) => ({
      name: v.name, severity: v.severity, vulnerableRange: v.range, status: STATUS[v.status],
      importPath: v.chain || null, fix: fixText(v), calls: v.calls,
      advisories: v.advisories.map((a) => ({
        id: String(a.url).split('/').pop(), title: a.title, url: a.url, severity: a.severity,
        status: STATUS[a.status], ...(a.reason && { reason: a.reason }), calls: a.calls,
      })),
    })),
  }, null, 2));
  process.exit(exitCode);
}

// 5b. Text report
if (!vulns.length) { console.log(color(32, 'No known vulnerabilities.')); process.exit(0); }
const LABEL = [color(90, 'NOT REACHABLE'), color('1;33', 'IMPORTED'), color('1;31', 'CALLED')];
const SEVC = { critical: '1;31', high: 31, moderate: 33, low: 90, info: 90 };
const dim = (s) => color(90, s);
for (const v of vulns) {
  console.log(`\n${LABEL[v.status]}  ${color(1, v.name)}  ${color(SEVC[v.severity], v.severity)}  ${dim(v.range)}`);
  console.log(`  path   ${v.chain ? v.chain.join(' → ') : dim('nothing in your code imports it')}`);
  for (const [i, c] of v.calls.slice(0, 5).entries()) {
    console.log(`  ${i ? '      ' : color(31, 'calls ')} ${c.file}:${c.line}${c.via.length ? dim(` → ${c.via.join(' → ')}`) : ''} → ${c.functions.map((f) => `${f}()`).join(', ')}`);
  }
  if (v.calls.length > 5) console.log(dim(`         +${v.calls.length - 5} more call sites (see --json)`));
  const reasons = new Set(v.advisories.map((a) => a.reason));
  const shared = reasons.size === 1 && v.advisories[0].reason;
  if (shared && v.status) console.log(`  note   ${dim(shared)}`);
  for (const a of v.advisories) {
    const id = String(a.url).split('/').pop();
    console.log(`  ${a.status === 2 ? color(31, '●') : dim('○')} ${dim(id)}  ${a.title}`);
    if (a.reason && v.status && !shared) console.log(dim(`                         ${a.reason}`));
  }
  const fix = fixText(v);
  if (fix) console.log(`  fix    ${fix}`);
}
console.log(`\n${vulns.length} vulnerable packages: ${color('1;31', `${count(2)} called`)}, ${color('1;33', `${count(1)} imported`)}, ${count(0)} not reachable`);
if (dependents > 0) console.log(dim(`npm audit shows ${auditTotal}: these ${vulns.length} plus ${dependents} that only depend on them and clear up once these are fixed.`));
if (count(2)) console.log(dim('Calls come from a static call graph and can over-report. Check a path before acting on it.'));
process.exit(exitCode);
