# Changelog

## 0.5.2 — 2026-12-17

- `--prepare` runs the project's own `nuxi prepare`, so Nuxt auto-imports are known without a manual step. Opt-in, because it loads your `nuxt.config` and modules.
- When no fix commit or version diff names the vulnerable functions, names mentioned in the advisory text are used, labeled as a guess.
- GitHub annotations and SARIF use paths from the repository root, so they land on the right file when the project is in a subfolder.
- GitHub releases are created from this changelog.

## 0.5.1 — 2026-12-17

- Each advisory shows the version that fixes it, or "no fix yet".
- Fix suggestions are checked instead of repeated: exact install commands for direct dependencies, a warning when npm's `--force` fix is a breaking change or a downgrade, detection of versions pinned in `overrides` or `resolutions`, and `resolutions` for yarn 1.

## 0.5.0 — 2026-12-17

- No usable fix commit: compares the installed version with the first fixed release (`npm diff`, same major version only).
- `.vulnreachignore` for accepted risks, with optional end dates.
- `--baseline` fails only on new findings. `--sarif` for GitHub code scanning.
- Says so when the call graph times out or GitHub's rate limit is hit, instead of results that look complete.
- Workspace packages are analyzed as code. Call sites in files nothing imports are marked.
- Accuracy benchmark: `npm run benchmark`.
- Works on Windows.

## 0.4.1 — 2026-12-17

- Each call site lists only the vulnerable functions it reaches.
- "No call found" wording, and IMPORTED is described as not proof of safety.

## 0.4.0 — 2026-12-17

- pnpm, yarn and bun projects.
- Nuxt and `unplugin-auto-import` auto-imports.
- GitHub Action that marks vulnerable calls on pull requests.
- `--fail-on` and `--pm`. Call graphs run in parallel.

## 0.3.2 — 2026-12-13

- The summary explains how the count relates to `npm audit`.

## 0.3.1 — 2026-12-13

- Follows every import path to a package, not only the first one.
- Tests and build config are kept apart from app code.

## 0.3.0 — 2026-12-13

- One line per call site and `--json` output.

## 0.2.0 — 2026-12-13

- First release: `npm audit`, import walk, fix-commit diffs and a Jelly call graph.
