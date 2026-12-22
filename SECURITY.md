# Security

Please report a vulnerability privately, through
[Report a vulnerability](https://github.com/Aycan214/packgo/security/advisories/new)
and not in a public issue. You get an answer within a week.

Only the latest release gets fixes.

## What PackGO does with your data

- Your source code, file names and settings never leave the computer.
- It sends the names and versions of your packages to the services that know
  about them, and nothing else:

  | Service | For |
  |---|---|
  | `api.osv.dev` | known vulnerabilities and malicious packages |
  | `api.deps.dev` | release dates, licenses, what a version brings along |
  | `registry.npmjs.org`, `api.npmjs.org` | details of a version, downloads, and the versions there are if the project has no lock file |
  | `proxy.golang.org` | Go versions, retractions and the `go.mod` files of your modules. PackGO asks the proxy not to fetch a module it doesn't have yet |
  | `raw.githubusercontent.com`, `www.cisa.gov` | CISA's list of exploited vulnerabilities, the same file for everybody |
  | `api.first.org` | EPSS scores, asked by CVE number |

- **Private package names stay here.** A package counts as private if it comes
  from another registry, belongs to a scope with a registry of its own, matches
  `GOPRIVATE` or `GONOSUMDB`, or is named in `--private` or in the config. The
  report says which names were held back and what could not be checked because of
  that.
- `--offline` sends nothing at all and works with the answers of earlier runs.
- Answers are kept in your user cache folder. `PACKGO_CACHE_DIR` moves it, `off`
  switches it off.

## What it does with the project

- It only reads files. It never runs code, scripts or a package manager in the
  project, and doesn't need `node_modules`. Only if a lock file is missing does it
  read npm's or pnpm's own note there.
- It takes the project and the answers of the services for hostile: names and
  texts are cleaned before they are shown, files and answers have size limits, and
  it follows no link that leads out of the project.
- `packgo fix` changes nothing without `--write`. With it, only `package.json` and
  `package-lock.json` are written. The old files are kept, the result is checked
  again, and `packgo undo` brings them back.
- What can't be checked is reported with the reason. A check that could not run
  never counts as passed.

## What it can't tell you

A package that nobody has reported yet can still be harmful. PackGO shows signs,
such as a release without the usual proof of origin, but it doesn't read the code
of your packages.
