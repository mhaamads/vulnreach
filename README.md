<div align="center">

# vulnreach

**Find out which vulnerable dependencies your code actually calls.**

[![npm version](https://img.shields.io/npm/v/vulnreach?color=cb3837)](https://www.npmjs.com/package/vulnreach)
[![CI](https://github.com/mhaamads/vulnreach/actions/workflows/test.yml/badge.svg)](https://github.com/mhaamads/vulnreach/actions/workflows/test.yml)
[![node](https://img.shields.io/node/v/vulnreach)](package.json)
[![license](https://img.shields.io/npm/l/vulnreach)](LICENSE)

</div>

`npm audit` tells you a dependency has a vulnerability. It doesn't tell you whether your code ever touches the vulnerable part, so most warnings end up ignored. vulnreach traces each one from your code to the vulnerable function and shows the exact line that reaches it.

## Quick start

```bash
npx vulnreach
```

Run it at the root of a project with `node_modules` installed. Works with **npm, pnpm, yarn and bun**, and with JavaScript, TypeScript, Vue, Svelte and Nuxt.

## Example

```
CALLED  qs  high  <=6.16.0
  path   src/app.js → body-parser → qs
  calls  src/app.js:11 → body-parser → parseObject()
  ● GHSA-hrpp-h998-j3pp  Prototype Pollution  · fixed in 6.7.3
  fix    npm audit fix
         updates qs 6.7.0 → 6.16.1 or later

IMPORTED  ws  high  8.0.0 - 8.22.2
  path   vite.config.ts → vite → ws
  note   only used by vite.config.ts, not your app code
  ○ GHSA-37g9-w4hg-h9qr  Memory exhaustion DoS  · fixed in 8.23.0

NOT REACHABLE  minimist  critical  1.0.0 - 1.2.5
  path   nothing in your code imports it

3 vulnerable packages: 1 called, 1 imported, 1 not reachable
```

| Status | Meaning | What to do |
|---|---|---|
| 🔴 **CALLED** | Your code calls the vulnerable function, directly or through other packages. | Fix now. |
| 🟡 **IMPORTED** | The package is loaded, but no vulnerable call was found, or only tests and build config use it. | Fix soon. Not proof it's safe. |
| ⚪ **NOT REACHABLE** | Installed, but nothing in your code imports it. | Fix when convenient. |

**Why fewer findings than `npm audit`?** `npm audit` also counts every package that merely depends on a vulnerable one. vulnreach counts only the packages that contain vulnerable code, and says how the numbers relate:

```
4 vulnerable packages: 0 called, 4 imported, 0 not reachable
npm audit shows 16: these 4 plus 12 that only depend on them
```

Fix suggestions are checked before they're shown: the exact fixed version, whether npm's own fix would be a breaking or downgrading change, and whether a pin in `overrides` or `resolutions` blocks it.

## Use in CI

### GitHub Action

Fails the check when a pull request contains a vulnerable call, and marks the call on the exact line in the diff. The run summary lists every vulnerable package.

```yaml
name: vulnreach
on: pull_request
jobs:
  vulnreach:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v7
      - uses: actions/setup-node@v7
        with:
          node-version: 22
      - run: npm ci
      - uses: mhaamads/vulnreach@v0
        with:
          fail-on: called   # called | imported | none
```

### Code scanning (SARIF)

To show findings in the repository's **Security → Code scanning** tab:

```yaml
      - run: npx vulnreach --sarif > vulnreach.sarif || true
      - uses: github/codeql-action/upload-sarif@v4
        with:
          sarif_file: vulnreach.sarif
```

### Fail only on new problems

Save today's results once, commit the file, and compare against it:

```bash
npx vulnreach --json > vulnreach-baseline.json
npx vulnreach --baseline vulnreach-baseline.json
```

### Accept a known risk

List it in `.vulnreachignore` by advisory or package. After the optional date it counts again.

```
GHSA-37g9-w4hg-h9qr  until 2027-03-01  # ws only runs in the dev server
minimatch                              # lint tooling only
```

## Options

| Option | Description |
|---|---|
| `--json` | Machine-readable output |
| `--sarif` | SARIF 2.1.0 output for code scanning |
| `--fail-on <level>` | Exit with 1 on `called`, `imported` (default) or `none` |
| `--baseline <file>` | Fail only on findings missing from an earlier `--json` result |
| `--pm <name>` | `npm`, `pnpm`, `yarn` or `bun`, when a project has several lockfiles |
| `--prepare` | Nuxt: run `nuxi prepare` first so auto-imports are known. Loads your `nuxt.config` |
| `--no-cache` | Skip the cache in `~/.cache/vulnreach` |

Set `GITHUB_TOKEN`, or log in with `gh`, to raise GitHub's rate limit for advisory lookups.

## How it works

1. **Find vulnerabilities.** `npm audit` for npm projects. For pnpm, yarn and bun, the installed packages are checked against the same npm advisory database.
2. **Check what's loaded.** Follows `import` and `require` from your files through `node_modules`, including Vue and Svelte files and Nuxt or `unplugin-auto-import` auto-imports. Tests and build config are kept apart from app code.
3. **Find the vulnerable functions.** Reads the commit that fixed each advisory and records the functions it changed. Without a usable commit, it compares your installed version with the first fixed release. As a last resort it uses function names mentioned in the advisory, and labels them as a guess.
4. **Check the calls.** Builds a call graph with [Jelly](https://github.com/cs-au-dk/jelly) and follows calls through other packages to the vulnerable functions.

Your code is only read, never run.

## Accuracy

`npm run benchmark` checks 10 small projects whose correct answer is known from the advisory:

| | Result |
|---|---|
| Vulnerable calls found | **6 of 6** |
| False alarms on safe code | 2 of 4 |

vulnreach leans toward reporting a possible call rather than missing a real one. Check a CALLED path before acting on it.

## Privacy

Your source code never leaves your machine. vulnreach sends:

- **Package names and versions** to the npm registry, as `npm audit` does
- **Advisory IDs** to the GitHub API, and downloads public fix commits

## Limitations

- JavaScript and TypeScript only. Yarn Plug'n'Play needs `nodeLinker: node-modules`.
- Nuxt auto-imports need a `.nuxt` folder. Use `--prepare`, or run `npx nuxi prepare` first.
- The call graph is approximate. It can report calls that can't happen, and it misses calls built at runtime (`eval`, computed `require`).
- If no fix commit, version diff or advisory text names the vulnerable functions, the advisory stays IMPORTED.

## Development

```bash
npm install
npm test            # self-check on the bundled sample project
npm run benchmark   # accuracy on known cases
```

Pushing a `v*.*.*` tag stages the release on npm from GitHub Actions with [provenance](https://docs.npmjs.com/generating-provenance-statements). It goes live only after a maintainer approves it with 2FA.

## License

[MIT](LICENSE)
