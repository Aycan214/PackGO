# Third-party notices

PackGO includes the following third-party software and data, each under its own
license.

## Embedded data

| Data | License | Source |
|---|---|---|
| Names of widely used npm packages, as `internal/lists/popular.txt` | MIT, © Titus Wormer | https://github.com/wooorm/npm-high-impact |
| Packages that the language replaces today, as `internal/lists/builtin.tsv` | MIT, © es-tooling contributors | https://github.com/es-tooling/module-replacements |

## Go modules compiled into the PackGO binary

| Module | Version | License |
|---|---|---|
| github.com/atotto/clipboard | v0.1.4 | BSD-3-Clause |
| github.com/aymanbagabas/go-osc52/v2 | v2.0.1 | MIT |
| github.com/charmbracelet/bubbles | v1.0.0 | MIT |
| github.com/charmbracelet/bubbletea | v1.3.10 | MIT |
| github.com/charmbracelet/colorprofile | v0.4.1 | MIT |
| github.com/charmbracelet/lipgloss | v1.1.0 | MIT |
| github.com/charmbracelet/x/ansi | v0.11.6 | MIT |
| github.com/charmbracelet/x/cellbuf | v0.0.15 | MIT |
| github.com/charmbracelet/x/term | v0.2.2 | MIT |
| github.com/clipperhouse/displaywidth | v0.9.0 | MIT |
| github.com/clipperhouse/stringish | v0.1.1 | MIT |
| github.com/clipperhouse/uax29/v2 | v2.5.0 | MIT |
| github.com/erikgeiser/coninput | v0.0.0-20211004153227-1c3628e74d0f | MIT |
| github.com/lucasb-eyer/go-colorful | v1.3.0 | MIT |
| github.com/mattn/go-isatty | v0.0.20 | MIT |
| github.com/mattn/go-localereader | v0.0.1 | MIT |
| github.com/mattn/go-runewidth | v0.0.19 | MIT |
| github.com/muesli/ansi | v0.0.0-20230316100256-276c6243b2f6 | MIT |
| github.com/muesli/cancelreader | v0.2.2 | MIT |
| github.com/muesli/termenv | v0.16.0 | MIT |
| github.com/rivo/uniseg | v0.4.7 | MIT |
| github.com/xo/terminfo | v0.0.0-20220910002029-abceb7e1c41e | MIT |
| go.yaml.in/yaml/v3 | v3.0.6 | MIT, Apache-2.0 |
| golang.org/x/crypto/x509roots/fallback | v0.0.0-20261202032733-168022f7de66 | BSD-3-Clause; the certificate list comes from Mozilla, MPL-2.0 |
| golang.org/x/mod | v0.44.0 | BSD-3-Clause |
| golang.org/x/sys | v0.50.0 | BSD-3-Clause |
| golang.org/x/term | v0.48.0 | BSD-3-Clause |
| golang.org/x/text | v0.45.0 | BSD-3-Clause |

## Services

PackGO asks these while it runs; none of their data is part of the binary. OSV
(CC-BY 4.0 and the licenses of its sources, among them the GitHub Advisory
Database, the Go vulnerability database and the OpenSSF list of malicious
packages), deps.dev (CC-BY 4.0), the npm registry, the Go module proxy, CISA's
Known Exploited Vulnerabilities (public domain) and FIRST's EPSS scores.
