# vulnreach

[![npm](https://img.shields.io/npm/v/vulnreach)](https://www.npmjs.com/package/vulnreach)
[![license](https://img.shields.io/npm/l/vulnreach)](LICENSE)

**`npm audit` tells you a dependency is vulnerable. vulnreach tells you if your code actually calls the vulnerable part.**

```bash
npx vulnreach
```

Run it at the root of an npm project.

## Example

```
CALLED  qs  high  <=6.16.0
  path   src/app.js → body-parser → qs
  calls  src/app.js:11 → body-parser → parseObject()
  ● GHSA-hrpp-h998-j3pp  qs vulnerable to Prototype Pollution
  fix    npm audit fix

IMPORTED  ws  high  8.0.0 - 8.22.2
  path   vite.config.ts → vite → ws
  ○ GHSA-37g9-w4hg-h9qr  Memory exhaustion DoS
                         only used by vite.config.ts, not your app code

NOT REACHABLE  minimist  critical  1.0.0 - 1.2.5
  path   nothing in your code imports it

3 vulnerable packages: 1 called, 1 imported, 1 not reachable
```

| Status | Meaning |
|---|---|
| **CALLED** | Your code calls the vulnerable function. Fix this first. |
| **IMPORTED** | The package is loaded, but no vulnerable call was found. |
| **NOT REACHABLE** | Installed, but never imported. |

## Why

Most audit warnings don't affect your app. The package is never loaded, only your build tools use it, or your code never calls the vulnerable function. vulnreach sorts them so you fix what matters first, and shows the exact file and line as proof.

### Why the count is lower than `npm audit`

`npm audit` counts every package on the way to a vulnerability. vulnreach counts only the packages that have the vulnerable code.

```
npm audit:  16 vulnerabilities
vulnreach:   4 vulnerable packages
             npm audit shows 16: these 4 plus 12 that only depend on them
```

The 12 have no bug of their own. They are flagged because they load one of the 4, and they clear up once the 4 are fixed.

## How it works

1. Gets the vulnerabilities from `npm audit`.
2. Follows your `import`s and `require`s to see which packages your code loads. `.vue` and `.svelte` files are included; `.gitignore`d files are skipped.
3. Reads each advisory's fix commit to find which functions were vulnerable.
4. Builds a call graph with [Jelly](https://github.com/cs-au-dk/jelly) to find calls to those functions, even through other packages.

## Options

```bash
npx vulnreach --json       # machine-readable output
npx vulnreach --no-cache   # skip the cache in ~/.cache/vulnreach
```

The exit code is `1` when anything is called or imported, so you can use it in CI.

Set `GITHUB_TOKEN` (or log in with `gh`) to raise GitHub's rate limit.

## Limits

- npm projects only (pnpm and yarn coming), JavaScript and TypeScript only.
- The call graph is approximate: it can report calls that never happen, and it misses calls built at runtime.
- Advisories without a linked fix commit can't go past IMPORTED.

## License

MIT
