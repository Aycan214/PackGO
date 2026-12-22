# ⬡ PackGO

**Health Check for Your npm and Go Packages** — *by Larch Studios*

[![Go](https://img.shields.io/badge/go-1.26+-6B8E7A?style=flat-square)](https://go.dev/)
[![CI](https://github.com/Aycan214/PackGO/actions/workflows/ci.yml/badge.svg)](https://github.com/Aycan214/PackGO/actions/workflows/ci.yml)
[![Rules](https://img.shields.io/badge/rules-37-DE8B4B?style=flat-square)](#what-it-finds)
[![Reads](https://img.shields.io/badge/reads-npm_·_Yarn_·_pnpm_·_Bun_·_Go-6B8E7A?style=flat-square)](#good-to-know)
[![License: MIT](https://img.shields.io/badge/license-MIT-ECEAE6?style=flat-square)](./LICENSE)

**PackGO** finds what is vulnerable, malicious, unused, abandoned or outdated in
your dependencies and tells you the few commands that matter most. It gives a
**Package Health Score (0–100)** with a clear verdict (`READY`, `NEEDS WORK` or
`NOT READY`). One binary: no Node, no `npm install` and no account needed. It runs
nothing from your project, and your source code never leaves your computer.

<p align="center">
  <img src="./docs/assets/demo.gif" alt="PackGO checks a small shop: 39 of 100, not ready, and six commands that help most, starting with two unused packages. Then it shows which packages bring qs along, and what packgo fix would change in package.json" width="880" />
</p>

**[Quick start](#quick-start-60-seconds)** ·
**[Benchmarks](#benchmarks)** ·
**[One plan](#one-plan-instead-of-a-hundred-findings)** ·
**[What it finds](#what-it-finds)** ·
**[Repair](#let-it-repair-packagejson)** ·
**[CI usage](#ci-usage)** ·
**[What it sends](#what-it-sends)** ·
**[Changelog](./CHANGELOG.md)**

> **Early development.** The rules planned for the first release are in. Read what
> it says before you delete a package.

---

## Benchmarks

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/assets/scorecard-dark.svg">
  <img alt="PackGO against the tools made for each job. Known vulnerabilities found, 1,769 in 32 projects picked after our last fix: PackGO 99.9 percent, osv-scanner 100, Grype 99.4, Trivy 99.0. Right when it calls a package unused, 46 projects it had never seen: PackGO 98 percent, fallow 90, Knip 65, depcheck 60. Unused packages found of 158 that the maintainers removed: PackGO 120, depcheck 157, Knip 153, fallow 137. Malicious versions caught of 200: PackGO and osv-scanner 200, npm audit 149, Trivy 2. Time per lock file: PackGO 4.0 seconds, Trivy 0.7, Grype 4.4, osv-scanner 5.5. Outdated packages found: PackGO 99.2 percent, npm outdated 99.8, npm-check-updates 98.8." src="docs/assets/scorecard-light.svg" width="760">
</picture>

The right answers come from the OSV database, from the maintainers' own commits and
from reading the code, not from PackGO. Every number, where the other tools are
better, what went wrong in our first run and how to reproduce it:
**[benchmarks/README.md](./benchmarks/README.md)**.

---

## Quick Start (60 Seconds)

### Install

With [Go](https://go.dev/dl/):

```bash
go install github.com/Aycan214/packgo@latest
```

Or from the source, which also gets you the example below:

```bash
git clone https://github.com/Aycan214/PackGO.git
cd PackGO
go build -o packgo .        # Windows: go build -o packgo.exe .
./packgo install            # puts it on your PATH, no administrator rights
```

Ready-made downloads for Windows, macOS and Linux come with the first release.

### Your first check

```bash
packgo path/to/project          # everything about its packages
packgo why lodash               # where it comes from, who uses it, what is known
packgo fix                      # what can be repaired; --write does it, undo takes it back
packgo . --html report.html     # a report with filters, to open or share
```

No project at hand? Try the shop in the recording above:

```bash
packgo examples/weak-shop
```

### Reading the result

- **Package health** is the overall score with a verdict, then one score per area:
  malicious packages, known vulnerabilities, supply chain, upkeep, unused and
  misplaced packages, lock files and licenses.
- **What to do, most useful first** is the plan: a few commands, each with the
  number of findings it closes and how big the step is.
- **Findings** go from critical to info, each with the evidence, the line and the
  way it came into your project.
- **Nothing is left out silently.** What can't be checked never counts as passed: a
  service that doesn't answer or a lock file that can't be read makes the check
  fail, with the reason and what to do.
- **Türkçe rapor:** `--lang tr` (or `PACKGO_LANG=tr`).

| Exit code | Meaning |
|---|---|
| 0 | OK |
| 1 | A gate failed |
| 2 | Error, or nothing could be checked |
| 130 | Interrupted |

## One plan instead of a hundred findings

Most vulnerabilities sit in packages you never chose. PackGO looks up what newer
versions of *your* packages bring along, and picks the smallest steps that close
the most: update within your ranges, upgrade one package, or force a version where
nothing else helps. Packages that only accept each other move in one command.
Where no fix exists yet, it says so instead of suggesting something that doesn't
help.

```
 What to do, most useful first

  1  Upgrade lodash from 4.17.15 to 4.18.1
     closes 1 finding(s) • small step
     Command Injection in lodash (CVE-2021-23337) and 4 more
     npm install lodash@^4.18.1
  2  Remove left-pad
     closes 2 finding(s) • 1 package(s) less
     nothing in the project uses it
     npm uninstall left-pad
```

## What it finds

- **Malicious packages:** versions on the OpenSSF list, versions the registry
  took down, and names that don't exist there, which anybody could register.
- **Known vulnerabilities**, sorted by what matters: whether attackers use them,
  how likely that is, and whether your code uses the package. For Go it looks
  whether the vulnerable package is imported at all.
- **Supply chain:** a checksum that differs from the registry, a package from an
  unexpected address, a release without the usual proof of origin, names one
  letter away from a popular one, releases only days old, install scripts.
- **Upkeep:** deprecated, retracted and abandoned packages, archived
  repositories, versions far behind, and packages that the language replaces.
- **Unused and misplaced packages:** declared but used nowhere, used only by
  source files that nobody imports, used but not declared, development packages in
  production code, and several copies of one package. PackGO reads the imports,
  scripts and settings files, and knows what common tools load by name.
- **Lock files and licenses:** missing, out of step or damaged lock files, and
  licenses you don't want.

`packgo rules` lists every rule, `packgo rules vuln.known` explains one.

### How sure it is

Each finding is *confirmed*, *likely* or *for review*. One for review never fails
a gate and is never repaired by `packgo fix`. A package counts as unused only if
its name stands nowhere in the project and no other package needs it there. If
something could still load it, PackGO doesn't call it unused and says what to look
at.

## Let it repair package.json

```sh
packgo fix            # shows the changes
packgo fix --write    # makes them
packgo undo           # takes them back
```

It takes out packages that are certainly unused, moves misplaced ones to the right
list, and declares missing ones. `package-lock.json` is changed the way npm
would. Afterwards the project is checked again, and if anything got worse the old
files come back. Upgrades are never made for you; the plan has the command.

## CI usage

```yaml
# .github/workflows/packages.yml
name: Packages
on:
  pull_request:
  schedule: [{ cron: "0 6 * * *" }]   # new vulnerabilities appear without a commit

permissions:
  contents: read
  pull-requests: write     # the comment
  security-events: write   # findings in code scanning

jobs:
  packgo:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v7
      - uses: Aycan214/PackGO@main
        with:
          fail-on: high
```

Until the first release the action builds PackGO from source, which takes about a
minute more. For the inputs and outputs, see [`action.yml`](action.yml).

Anywhere else, run the binary and pick the formats you need:

```bash
packgo . --fail-on high --output-format json,sarif,junit,gitlab
```

`--badge packages.svg` writes a badge, and `--baseline old.json` lets only new
findings fail.

## Accepting a finding

```yaml
# .packgo.yml
fail-on: high
cooldown: 7d                   # report releases younger than this
private: ["@acme/*"]           # never looked up in public services
keep: [some-plugin]            # counts as used
licenses-deny: ["AGPL-3.0*"]
ignore:
  - rule: vuln.known
    url: lodash
    reason: "only used in the build"
    until: 2027-03-31
```

An accepted finding no longer counts, but it stays in the report with its reason.
A typo, an expired date and an entry that matches nothing are reported. The
command line wins over the file.

## What it sends

Names and versions of your public packages, to OSV, deps.dev, the npm registry,
the Go module proxy and FIRST. No source code, no file names. Names that look
private stay here, and `--offline` sends nothing at all. Details are in
[SECURITY.md](SECURITY.md).

## Good to know

- It reads `package-lock.json`, `yarn.lock` (1 and Berry), `pnpm-lock.yaml`,
  `bun.lock`, `package.json`, `go.mod` and `go.sum`. The old binary `bun.lockb`
  can't be read; the report says how to convert it.
- Without a lock file it checks what npm noted in `node_modules`, or else the
  versions that an install would bring today. The report says which, and calls
  what it finds that way *likely*. For Yarn and Bun it always works them out.
- Manifests in example and test folders are left out and listed.
- The first run on a large project takes a while, because the services are asked
  about every package. The answers are kept, so the next one takes seconds.
- A package that nobody has reported yet can still be harmful.

## Contributing & License

Issues and pull requests are welcome. Run `go test ./...` before sending a
change. The recording above is made with
[VHS](https://github.com/charmbracelet/vhs): `vhs docs/assets/demo.tape`.

PackGO is released under the [MIT License](./LICENSE). The Go modules and data
lists inside have their own licenses; see
[THIRD_PARTY_NOTICES.md](./THIRD_PARTY_NOTICES.md).
