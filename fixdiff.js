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

// Changed line numbers on the new side of a unified diff, per file
function changedLines(diff) {
  const out = new Map(); let file, line;
  for (const l of diff.split('\n')) {
    if (l.startsWith('+++ ')) { file = l.slice(4).replace(/^b\//, ''); continue; }
    const h = l.match(/^@@ -\d+(?:,\d+)? \+(\d+)/);
    if (h) { line = +h[1]; continue; }
    if (!file || file === '/dev/null' || line === undefined || l.startsWith('--- ')) continue;
    if (l.startsWith('+')) { (out.get(file) ?? out.set(file, new Set()).get(file)).add(line); line++; }
    else if (l.startsWith('-')) (out.get(file) ?? out.set(file, new Set()).get(file)).add(line); // deletion sits at this new-side line
    else if (l.startsWith(' ')) line++;
  }
  return out;
}

// -> Map(file path in repo -> Set(function names)); innermost named function around each changed line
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
  const result = new Map();
  const changed = [...changedLines(diff)].filter(([file]) => !/\.min\./.test(file) && /\.[cm]?[jt]sx?$/.test(file)
    && !/(^|\/)(test|tests|__tests__|spec)\//.test(file) && !/\.(test|spec)\./.test(file));
  const sources = await Promise.all(changed.map(([file]) => get(`https://raw.githubusercontent.com/${owner}/${repo}/${sha}/${file}`)));
  for (const [i, [file, lines]] of changed.entries()) {
    let ast; try { ast = parse(sources[i], PARSE_OPTS); } catch { continue; }
    const fns = []; eachFunction(ast, (n, name) => fns.push({ n, name }));
    const names = new Set();
    for (const ln of lines) {
      const inner = fns.filter(({ n }) => n.loc.start.line <= ln && ln <= n.loc.end.line)
        .sort((a, b) => (a.n.loc.end.line - a.n.loc.start.line) - (b.n.loc.end.line - b.n.loc.start.line));
      const named = inner.find((f) => f.name); // anonymous callback -> its named parent
      // ponytail: skip lines whose innermost function is a whole-file IIFE wrapper (>2000 lines), it is not a real target
      if (named && named.n.loc.end.line - named.n.loc.start.line < 2000) names.add(named.name);
    }
    if (names.size) result.set(file, names);
  }
  return result;
}
