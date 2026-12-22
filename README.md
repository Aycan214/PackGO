# PackGO

Keeps the packages of a project healthy, by Larch Studios. It finds what is
vulnerable, malicious, unused, abandoned or outdated in your npm and Go
dependencies, and tells you the few commands that matter most.

> **Early development.** There is no release yet. Read what it says before you
> delete a package.

## Try it

```sh
go build -o packgo .
./packgo path/to/project
```

It is a single binary. It needs no Node, no `npm install` and no account, runs
nothing from your project, and your source code never leaves your computer.

```sh
packgo . --fail-on high         # CI gate: exit 1 on high findings
packgo . --html report.html     # also json, sarif, markdown, junit, gitlab, github
packgo . --baseline old.json    # only new findings fail
packgo why lodash               # where it comes from, who uses it, what is known
packgo fix                      # show what can be repaired; --write does it, undo takes it back
packgo . --lang tr              # Turkish report
packgo rules                    # list the rules
```

| Exit code | Meaning |
|---|---|
| 0 | OK |
| 1 | A gate failed |
| 2 | Error, or nothing could be checked |
| 130 | Interrupted |

## What you get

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

`packgo rules` lists all of them.

### How sure it is

Each finding is *confirmed*, *likely* or *for review*. One for review never fails
a gate and is never repaired by `packgo fix`. A package counts as unused only if
its name stands nowhere in the project and no other package needs it there. If
something could still load it, PackGO doesn't call it unused and says what to look
at.

### One plan instead of a hundred findings

Most vulnerabilities sit in packages you never chose. PackGO looks up what newer
versions of *your* packages bring along, and picks the smallest steps that close
the most: update within your ranges, upgrade one package, or force a version where
nothing else helps. Packages that only accept each other move in one command.
Where no fix exists yet, it says so instead of suggesting something that doesn't
help.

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

## In CI

```yaml
- uses: Aycan214/packgo@v0
  with:
    fail-on: high
```

The Action comments on the pull request, sends the findings to code scanning and
sets the outputs `score`, `verdict` and `exit-code`.

What can't be checked never counts as passed: a service that doesn't answer or a
lock file that can't be read makes the check fail, with the reason and what to do.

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

## License

[MIT](LICENSE). The Go modules and data lists inside have their own licenses; see
[THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).
