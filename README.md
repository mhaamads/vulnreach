# vulnreach

**Find out which vulnerabilities in your dependencies your code actually calls.**

`npm audit` tells you a package you depend on has a vulnerability. It doesn't tell you whether your code ever touches the vulnerable part. In a typical project most audit findings are noise: the package sits in `node_modules` but nothing loads it, or it's only used by your linter, or your code never calls the vulnerable function.

vulnreach answers the question that matters: **does this vulnerability affect my app?** It shows the exact line in your code that leads to the vulnerable function.

```bash
npx vulnreach
```

Run it at the root of your project.

## Example

```
CALLED         HIGH     qs
  imported via: src/app.js → body-parser → qs
  - qs vulnerable to Prototype Pollution
      vulnerable call: src/app.js:11 → via body-parser → qs → parseObject()

CALLED         HIGH     lodash
  - Command Injection in lodash
      vulnerable call: src/app.js:5 → template()

IMPORTED       HIGH     ws
  imported via: vite.config.ts → vite → ws
      only reached from build/lint config (vite.config.ts), not your app code

NOT REACHABLE  CRITICAL minimist
  installed, but nothing in your code imports it

4 vulnerable packages: 2 with vulnerable calls, 1 imported, 1 not reachable.
```

## What the labels mean

| Label | Meaning | What to do |
|---|---|---|
| **CALLED** | Your code calls the vulnerable function, directly or through other packages. The file and line are shown. | Fix now |
| **IMPORTED** | Your code loads the package, but no call to the vulnerable function was found (or the function isn't known). | Fix soon |
| **NOT REACHABLE** | Installed, but nothing in your code imports it. | Fix when convenient |

## How it helps

- **Less noise:** you get a short list of real problems instead of 40 audit warnings. You stop ignoring audits because of all the false alarms.
- **Fix the right thing first:** a CRITICAL that is NOT REACHABLE can wait. A HIGH with a vulnerable call in your request handler can't.
- **Evidence:** "this line calls the vulnerable function" or "nothing imports this package" is a concrete answer for a security review.
- **CI gate:** the exit code is `1` when a vulnerable package is called or imported, `0` otherwise.

## How it works

1. **Vulnerabilities:** runs `npm audit`, which uses the GitHub Advisory Database.
2. **Is the package loaded?** Follows `import` / `require` from your source files through `node_modules`. Build output and anything in `.gitignore` is skipped. `.vue` and `.svelte` components are included.
3. **Which functions are vulnerable?** GitHub's advisory data has no function names for npm packages. vulnreach reads the commit that fixed each advisory and records the functions the fix changed.
4. **Does your code call them?** Builds a call graph with [Jelly](https://github.com/cs-au-dk/jelly), a static analyzer for JavaScript and TypeScript from Aarhus University. It finds calls even when they pass through other packages, for example `your code → body-parser → qs`.

GitHub lookups are cached in `~/.cache/vulnreach`. A repeat run takes a few seconds.

## Options

| Option | Effect |
|---|---|
| `--no-cache` | Don't read or write the cache |
| `GITHUB_TOKEN` env var | Raises GitHub's rate limit from 60 to 5,000 requests/hour. A `gh` login is used automatically if you have one. |

## Requirements

- Node.js 20+
- An npm project with `node_modules` installed and a `package-lock.json`

## Limits

- **npm only.** pnpm and yarn projects aren't supported yet.
- **JavaScript and TypeScript only.**
- **Can over-report.** The call graph is approximate: generic helpers (like lodash's internal `apply`) can make it report calls that can't happen. Check a CALLED path before acting on it.
- **Can miss calls.** Code built at runtime (`eval`, computed `require`) isn't followed. An advisory with no linked fix commit stays IMPORTED.
- **Advisory-level, not exploit-level.** "Called" means the vulnerable function runs. Whether attacker-controlled input reaches it is still your call.

## License

MIT. Uses [Jelly](https://github.com/cs-au-dk/jelly) (BSD-3-Clause).
