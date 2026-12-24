# Changelog

## [Unreleased]

The first version.

- Reads npm, Yarn (1 and Berry), pnpm, Bun and Go projects, with workspaces and
  several lock files.
- 37 rules in seven groups: malicious packages, known vulnerabilities, supply
  chain, upkeep, unused and misplaced packages, lock files, licenses.
- Projects without a lock file: PackGO checks what npm or pnpm noted in
  `node_modules`, or the versions that an install would bring today.
- What `package.json` asks for and the lock file doesn't have is checked as well, in
  the versions that an install would bring today. If those can't be worked out, the
  checks say so instead of looking complete.
- A known vulnerability weighs less when the vulnerable package never runs in the
  product: nothing uses the package that brings it, it only works on the developer's
  machine (Metro, the Expo tools, webpack-dev-server), or it is the server half of a
  package that a browser app uses. The report says why.
- Unused packages with the reason, also those that only unused files or other
  unused packages need. When something could still load one, it says so.
- For packages that no code imports, PackGO knows the tools that load them by
  themselves, such as database drivers, test runners, bundlers and generators, and
  looks for the setting that makes them do so. Without that setting it says so.
- Follows settings that one package of a workspace hands to another, such as a shared
  ESLint or PostCSS configuration, and counts what they load for the package that uses them.
- Follows which files are in use through routes, globs, aliases, pages of
  frameworks and generated code, to find packages that only unused files need.
- Quick from the first run on: PackGO reads the source code while the public databases
  answer, asks each of them many things at once but only what the chosen checks need,
  and keeps the answers for the next run. A scan for vulnerabilities alone asks the npm
  registry only about versions that nobody else knows and about what the plan names.
- A service that says it is busy is left alone and then asked more slowly. If it wants
  minutes of rest, PackGO doesn't wait, and neither do other runs with the same cache.
  The report says what is missing: without the npm registry the vulnerabilities are still
  complete, but the versions in the plan are marked as not confirmed.
- A priority from what is known about each vulnerability: attacks seen (CISA KEV),
  probability of one (EPSS), and whether the project uses the package at all. For
  Go, whether the vulnerable package is imported.
- A plan with the few commands that close the most. Packages that only accept
  each other move together.
- `packgo fix` takes out unused packages and moves misplaced ones, in
  `package.json` and `package-lock.json`, with a backup and `packgo undo`.
- `packgo why` for one package.
- Terminal, HTML, JSON, SARIF, Markdown, JUnit, GitLab and GitHub reports, a
  badge, a baseline, and English and Turkish throughout.
- A GitHub Action. While there is no release, it builds PackGO from its source.
- A comparison with nine other tools, with the scripts that repeat it, in
  [`benchmarks/`](benchmarks/README.md), and a neglected project to try PackGO on in
  `examples/weak-shop`.
