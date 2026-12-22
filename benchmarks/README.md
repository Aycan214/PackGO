# Benchmarks

**Does a package checker find what is really wrong, without sending you after
packages that are fine?** PackGO and the free tools that people use for the same
jobs checked the same real projects on the same machine, each at a fixed version.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="../docs/assets/scorecard-dark.svg">
  <img alt="PackGO against other package checkers; every number is in the tables below" src="../docs/assets/scorecard-light.svg" width="760">
</picture>

**The right answers don't come from PackGO.** Which advisory holds for which version
is worked out from the OSV database with npm's own `semver` and Go's own
`x/mod/semver`. Which packages are installed comes from the package managers' own
lock file readers. Which packages are unused starts from commits in which the
maintainers removed them.

## Known vulnerabilities, 32 new projects

This is the number to compare. A rule picked the most starred TypeScript, JavaScript
and Go projects that PackGO had never been tried on
([`known/pick.py`](known/pick.py)), after our last fix, and every tool ran once.
That gave 77 lock files.

| Tool | Version | Vulnerabilities found (1,769) | Share | Not in the labels |
|---|---|---:|---:|---:|
| osv-scanner | 2.8.0 | **1,769** | **100 %** | 0 |
| **PackGO** | `2fbff2a` | 1,767 | 99.9 % | 1 |
| Grype, with development packages | 0.124.0, Syft 1.52.0 | 1,758 | 99.4 % | 7 |
| Trivy, with development packages | 0.77.0 | 1,751 | 99.0 % | 8 |
| Grype, as it comes | 0.124.0 | 1,119 | 63.3 % | 7 |

- **The two that PackGO leaves out** are advisories for SheetJS 0.20.3 from its
  maker's own site. By the text of both advisories the problem is fixed there; only
  the version range, which knows npm alone, says otherwise. Trivy and Grype leave them
  out too.
- **The one that isn't in the labels** is real. It is in a part of a project without a
  lock file, where PackGO works out what an install would bring. The labels only know
  lock files.
- **Built-in audits:** `npm audit`, `pnpm audit` and `yarn npm audit` found 1,224 of
  the 1,226 npm entries in the lock files that they could read. They gave no result
  for 19 others with 460 entries; 18 of those belong to Yarn 1, which has a command of
  its own that we didn't run.

## The two sets before it

| Tool | 26 projects we tuned on (2,244) | 22 held-out projects (1,256) |
|---|---:|---:|
| PackGO, first run | 2,244 | **1,092** |
| PackGO, now | 2,244 | 1,256 |
| Grype, with development packages | 2,216 | 1,242 |
| osv-scanner | 2,244 | 1,231 |
| Trivy | 2,223 | 1,097 |
| Grype, as it comes | 1,742 | 797 |

**The held-out projects showed what the first set had hidden.** PackGO found only 87
percent there, less than osv-scanner, Grype and Trivy: one entry in the lock file of
Vue that it couldn't read hid all the others. That is fixed, so its last line is not an
independent result, and that is why the 32 new projects exist.

## Unused packages

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="../docs/assets/unused-dark.svg">
  <img alt="How often a tool is right when it calls a package unused: PackGO 98 percent, fallow 90, Knip 65, depcheck 60" src="../docs/assets/unused-light.svg" width="760">
</picture>

46 projects, taken just before a commit in which their maintainers removed unused
packages. PackGO saw them for the first time in this run. Every package that a tool
called unused was then checked in the project's code: 715 packages, about half by
fixed rules and half by reading the code.

| Tool | Version | Calls unused | Right | Wrong | Undecided | Right when it says so | Of the 158 that maintainers removed |
|---|---|---:|---:|---:|---:|---:|---:|
| **PackGO** | `2fbff2a` | 264 | 257 | **5** | 2 | **98 %** | 120 |
| fallow | 3.58.0 | 322 | 278 | 31 | 13 | 90 % | 137 |
| Knip | 6.57.0 | 556 | **349** | 189 | 18 | 65 % | 153 |
| depcheck | 1.4.7 | 573 | 319 | 211 | 43 | 60 % | **157** |

- **PackGO prefers silence to a wrong answer.** It names fewer packages than the
  others, but you can delete what it names. For another 100 packages it says that it
  isn't sure, and what to look at; 31 of the 158 are among those.
- **The 5 mistakes** were two resolvers that ESLint settings name in short, two
  packages that only generated code needs, and one that only a file on the ignore
  list of Git imports. Three of them are fixed since. The two around generated code,
  `@protobuf-ts/plugin` and `@protobuf-ts/runtime` in one project, are still wrong, but
  PackGO now calls them "likely" unused instead of certain. A new run gives a slightly
  better number, which is no longer independent.
- **Knip and fallow also find unused files and exports.** PackGO doesn't.
- The tools ran without executing any code of the projects. Knip and depcheck
  normally load some settings files, so they may do better on your computer. That
  may have added to their mistakes.

## Malicious packages

A lock file with 200 npm versions from the OpenSSF list of malicious packages and
the current versions of 100 popular harmless ones. Nothing is installed.

| Tool | Warns about (200) | Harmless ones called malicious (100) |
|---|---:|---:|
| **PackGO** | **200** | 0 |
| **osv-scanner** | **200** | 0 |
| npm audit | 149 | 0 |
| Grype | 148 | 0 |
| Trivy | 2 | 0 |

PackGO and osv-scanner read the list that the labels come from, so this test favors
them. The others only know what GitHub has an advisory for. No tool here finds a malicious package
that nobody has reported yet.

## Time

Known vulnerabilities only, median per lock file of the 32 new projects, with five
containers running at once:

| Tool | Median | Slowest |
|---|---:|---:|
| Trivy | 0.7 s | 7 s |
| PackGO, first run | 4.0 s | 51 s |
| Grype with Syft | 4.4 s | 14 s |
| osv-scanner | 5.5 s | 24 s |

Trivy, Grype and osv-scanner had their database on disk; downloading it isn't counted.
PackGO asked the public services. With everything switched on, a first run and a second
one take:

| Project | Packages | First run | Again |
|---|---:|---:|---:|
| Hugo | 179 | 4 s | 0.1 s |
| Mermaid | 1,396 | 14 s | 1.0 s |
| Excalidraw | 2,103 | 26 s | 1.4 s |
| Storybook | 3,860 | 47 s | 2.8 s |

## Outdated packages

38 projects we tuned on, compared with the registry: `npm outdated` found 1,017 of
1,019 outdated packages, PackGO 1,011 and npm-check-updates 1,007. PackGO also named
all 54 that their authors had given up. We haven't repeated this on held-out projects.

## Where the other tools are better

- **Trivy, Grype and osv-scanner** check container images, operating systems and many
  more languages. PackGO knows npm and Go.
- **They work offline** with a database on disk, and Trivy is the fastest. PackGO asks
  public services, so its first run on a large project takes up to a minute.
- **Knip and depcheck find more unused packages**, if you don't mind checking each one.
- **npm outdated and npm-check-updates** are made for updates and can write the new
  versions into `package.json`. PackGO only prints the commands.
- **govulncheck** follows the calls in Go code and is more exact about what your
  program reaches. PackGO looks at imports and the names that are used.

Not compared: Snyk, Socket, Aikido and Mend, which need an account and send project
data to their services.

## Limits

- We wrote PackGO, and we wrote the scripts that compare it.
- PackGO, osv-scanner and the labels all use OSV data. A vulnerability that is
  missing there is missing for all three.
- **Found** counts every advisory for every installed version, development packages
  included. For your risk some matter much more than others.
- We judged half of the unused packages ourselves, by reading the code. Every
  judgement and its reason is in [`unused/`](unused).
- The maintainers may have used Knip or depcheck to find what they removed, which
  would favor those two in the last column.
- Advisories appear every day, so a new run gives slightly different numbers.
- Measured on 22 December 2026 on one Windows 11 computer, in Docker containers.

## Run it yourself

Docker, Go, Python and Git are enough:

```bash
benchmarks/run.sh known fresh                     # the 32 new projects, all tools
benchmarks/run.sh known held-out packgo trivy     # the tools you name
benchmarks/run.sh malware
benchmarks/run.sh unused held-out 5               # the first five projects, about five minutes
benchmarks/run.sh unused held-out                 # all of them, about an hour
python benchmarks/charts.py                       # draws the pictures from results.json
```

The first run downloads the advisory databases, about 1 GB.
