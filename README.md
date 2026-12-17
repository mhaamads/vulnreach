# vulnreach

[![npm](https://img.shields.io/npm/v/vulnreach)](https://www.npmjs.com/package/vulnreach)
[![license](https://img.shields.io/npm/l/vulnreach)](LICENSE)

**`npm audit` tells you a dependency is vulnerable. vulnreach tells you if your code actually calls the vulnerable part.**

```bash
npx vulnreach
```

Run it at the root of your project. Works with npm, pnpm, yarn and bun.

## Example

```
CALLED  qs  high  <=6.16.0
  path   src/app.js → body-parser → qs
  calls  src/app.js:11 → body-parser → parseObject()
  ● GHSA-hrpp-h998-j3pp  qs vulnerable to Prototype Pollution
  fix    npm audit fix

IMPORTED  ws  high  8.0.0 - 8.22.2
  path   vite.config.ts → vite → ws
  note   only used by vite.config.ts, not your app code
  ○ GHSA-37g9-w4hg-h9qr  Memory exhaustion DoS

NOT REACHABLE  minimist  critical  1.0.0 - 1.2.5
  path   nothing in your code imports it

3 vulnerable packages: 1 called, 1 imported, 1 not reachable
```

| Status | Meaning |
|---|---|
| **CALLED** | Your code calls the vulnerable function. Fix this first. |
| **IMPORTED** | The package is loaded, but no vulnerable call was found, or it's only used by tests and build config. This is not proof it's safe: the call graph can miss calls. |
| **NOT REACHABLE** | Installed, but never imported. |

## Why

Most audit warnings don't affect your app. The package is never loaded, only your build tools or tests use it, or your code never calls the vulnerable function. vulnreach sorts them so you fix what matters first, and shows the exact file and line as proof.

### Why the count is lower than `npm audit`

`npm audit` counts every package on the way to a vulnerability. vulnreach counts only the packages that have the vulnerable code.

```
npm audit:  16 vulnerabilities
vulnreach:   4 vulnerable packages
             npm audit shows 16: these 4 plus 12 that only depend on them
```

The 12 have no bug of their own. They clear up once the 4 are fixed.

## GitHub Action

Checks every pull request and marks each vulnerable call on the line that makes it.

```yaml
name: vulnreach
on: pull_request
jobs:
  vulnreach:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-node@v4
        with:
          node-version: 22
      - run: npm ci
      - uses: mhaamads/vulnreach@v0
        with:
          fail-on: called   # called | imported | none
```

The run summary gets a table of every vulnerable package.

To see findings in the **Security → Code scanning** tab instead, upload SARIF:

```yaml
      - run: npx vulnreach --sarif > vulnreach.sarif || true
      - uses: github/codeql-action/upload-sarif@v3
        with:
          sarif_file: vulnreach.sarif
```

## Options

```bash
npx vulnreach --json              # machine-readable output
npx vulnreach --sarif             # for GitHub code scanning
npx vulnreach --fail-on called    # exit 1 only for vulnerable calls
npx vulnreach --baseline b.json   # fail only on findings not in b.json
npx vulnreach --pm pnpm           # choose when you have several lockfiles
npx vulnreach --no-cache          # skip the cache in ~/.cache/vulnreach
```

Create a baseline with `npx vulnreach --json > b.json`, so CI fails only on new problems.

### Accepting a risk

List it in `.vulnreachignore`, by advisory or package, with an optional end date:

```
GHSA-37g9-w4hg-h9qr  until 2027-03-01  # ws is dev-server only
minimatch                              # lint tooling only
```

After the date, the finding counts again.

Set `GITHUB_TOKEN` (or log in with `gh`) to raise GitHub's rate limit.

## How it works

1. **Vulnerabilities:** `npm audit` for npm projects. For pnpm, yarn and bun, the installed packages are checked against the same npm advisory database.
2. **Is it loaded?** Follows `import` and `require` from your files through `node_modules`. Covers `.vue` and `.svelte` files and Nuxt or `unplugin-auto-import` auto-imports. Tests and build config are kept apart from app code; `.gitignore`d files are skipped.
3. **Which functions are vulnerable?** Reads each advisory's fix commit and records the functions it changed. With no usable commit, it compares your installed version with the first fixed release (`npm diff`).
4. **Are they called?** Builds a call graph with [Jelly](https://github.com/cs-au-dk/jelly), following calls through other packages.

## Accuracy

`npm run benchmark` runs 10 small projects where the right answer is known from the advisory:

| | Result |
|---|---|
| Vulnerable calls found | 6 of 6 |
| False alarms on safe code | 2 of 4 (`semver.valid()`, `bodyParser.json()`) |

vulnreach leans toward reporting a call rather than missing one.

## Limits

- JavaScript and TypeScript only. Yarn Plug'n'Play needs `nodeLinker: node-modules`.
- Nuxt auto-imports need a `.nuxt` folder (`npx nuxi prepare`).
- The call graph is approximate: it can report calls that never happen, and it misses calls built at runtime.
- If neither a fix commit nor a same-major version diff identifies the vulnerable functions, the advisory stays IMPORTED.
- Call sites in files no other file imports are marked: they may be entry points or dead code.

## License

MIT
