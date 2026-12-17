// Fix-commit diff -> names of the functions the fix changed.
import { parse } from '@babel/parser';

export const PARSE_OPTS = { sourceType: 'unambiguous', errorRecovery: true, allowReturnOutsideFunction: true, plugins: ['jsx', 'typescript'] };
const isFn = (n) => /Function|Method/.test(n.type) && n.type !== 'TSDeclareMethod';

// Walk an AST, calling visit(fnNode, name) for every function, with the best name available.
export function eachFunction(ast, visit) {
  const keyName = (k) => k && (k.name ?? k.value);
  (function walk(n, parent) {
    if (!n || typeof n.type !== 'string') return;
    if (isFn(n)) {
      const name = n.id?.name ?? keyName(n.key)
        ?? (parent?.type === 'VariableDeclarator' && parent.id.name)
        ?? (parent?.type === 'AssignmentExpression' && (parent.left.property ? keyName(parent.left.property) : parent.left.name))
        ?? (parent?.type === 'ObjectProperty' && keyName(parent.key));
      visit(n, name || null);
    }
    for (const k in n) {
      if (k === 'loc' || k === 'leadingComments' || k === 'trailingComments') continue;
      const v = n[k];
      if (Array.isArray(v)) v.forEach((c) => walk(c, n)); else if (v && typeof v.type === 'string') walk(v, n);
    }
  })(ast.program, null);
}

// Changed line numbers of a unified diff, per file. side 'new' = the fixed code, 'old' = the code before the fix
function changedLines(diff, side = 'new') {
  const out = new Map(); let file, line;
  const mark = () => (out.get(file) ?? out.set(file, new Set()).get(file)).add(line);
  const [mine, other] = side === 'new' ? ['+', '-'] : ['-', '+'];
  for (const l of diff.split('\n')) {
    if (l.startsWith(side === 'new' ? '+++ ' : '--- ')) { file = l.slice(4).replace(/^[ab]\//, ''); continue; }
    if (l.startsWith('+++ ') || l.startsWith('--- ')) continue;
    const h = l.match(/^@@ -(\d+)(?:,\d+)? \+(\d+)/);
    if (h) { line = +(side === 'new' ? h[2] : h[1]); continue; }
    if (!file || file === '/dev/null' || line === undefined) continue;
    if (l.startsWith(mine)) { mark(); line++; }
    else if (l.startsWith(other)) mark(); // the other side's change sits at this line
    else if (l.startsWith(' ')) line++;
  }
  return out;
}

const SOURCE = (file) => !/\.min\.|\.d\.[cm]?ts$|\.map$/.test(file) && /\.[cm]?[jt]sx?$/.test(file)
  && !/(^|\/)(test|tests|__tests__|spec)\//.test(file) && !/\.(test|spec)\./.test(file);

// Innermost named function around each changed line of one file's source -> Set(names)
function functionsAt(src, lines) {
  let ast; try { ast = parse(src, PARSE_OPTS); } catch { return new Set(); }
  const fns = []; eachFunction(ast, (n, name) => fns.push({ n, name }));
  const names = new Set();
  for (const ln of lines) {
    const inner = fns.filter(({ n }) => n.loc.start.line <= ln && ln <= n.loc.end.line)
      .sort((a, b) => (a.n.loc.end.line - a.n.loc.start.line) - (b.n.loc.end.line - b.n.loc.start.line));
    const named = inner.find((f) => f.name); // anonymous callback -> its named parent
    // ponytail: skip lines whose innermost function is a whole-file IIFE wrapper (>2000 lines), it is not a real target
    if (named && named.n.loc.end.line - named.n.loc.start.line < 2000) names.add(named.name);
  }
  return names;
}

// GitHub fix commit -> Map(file path in repo -> Set(function names)), read from the fixed code
export async function fixedFunctions(commitUrl) {
  const m = commitUrl.match(/github\.com\/([^/]+)\/([^/]+)\/(?:pull\/\d+\/)?commits?\/([0-9a-f]{7,40})/);
  if (!m) return new Map();
  const [, owner, repo, sha] = m;
  const get = async (url) => { // throw on failure so a partial result is never cached
    const r = await fetch(url);
    if (!r.ok) throw new Error(`${r.status} ${url}`);
    return r.text();
  };
  const diff = await get(`https://github.com/${owner}/${repo}/commit/${sha}.diff`);
  const changed = [...changedLines(diff)].filter(([file]) => SOURCE(file));
  const sources = await Promise.all(changed.map(([file]) => get(`https://raw.githubusercontent.com/${owner}/${repo}/${sha}/${file}`)));
  const result = new Map();
  for (const [i, [file, lines]] of changed.entries()) {
    const names = functionsAt(sources[i], lines);
    if (names.size) result.set(file, names);
  }
  return result;
}

// npm diff between the installed version and the first fixed one -> Map(file in package -> Set(function names)),
// read from the installed code itself (the diff's old side), so no GitHub access is needed
export function versionDiffFunctions(diff, readInstalled) {
  const result = new Map();
  for (const [file, lines] of changedLines(diff, 'old')) {
    if (!SOURCE(file)) continue;
    const names = functionsAt(readInstalled(file), lines);
    if (names.size) result.set(file, names);
  }
  return result;
}

// Last resort: function names the advisory text mentions, like `_.template`, `qs.stringify` or `merge()`
export function namesFromText(text, pkg) {
  const alias = [...new Set(['_', pkg.replace(/^@.*\//, '').replace(/[-.](\w)/g, (m, c) => c.toUpperCase())])].map((x) => x.replace(/[$.*+?^(){}|[\]\\]/g, '\\$&')).join('|');
  const names = new Set();
  for (const m of text.matchAll(new RegExp(`(?<![\\w$])(?:${alias})\\.([A-Za-z_$][\\w$]*)`, 'g'))) names.add(m[1]);
  for (const m of text.matchAll(/`(?:[\w$]+\.)+([A-Za-z_$][\w$]*)(?:\(\))?`|`([A-Za-z_$][\w$]*)\(\)`/g)) names.add(m[1] || m[2]);
  for (const w of ['prototype', 'constructor', 'toString', 'call', 'apply', 'length', 'js', 'json']) names.delete(w);
  return names;
}
