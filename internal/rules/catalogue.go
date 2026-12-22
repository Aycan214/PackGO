// Package rules holds the checks. A rule looks at what the project declares,
// installs and uses, and at what the public services say about it.
package rules

import "github.com/Aycan214/packgo/internal/scanner"

const (
	critical = scanner.SeverityCritical
	high     = scanner.SeverityHigh
	medium   = scanner.SeverityMedium
	low      = scanner.SeverityLow
	info     = scanner.SeverityInfo
)

// All lists every rule, in category order.
func All() []scanner.Rule { return all }

func rule(id string) scanner.Rule {
	for _, r := range all {
		if r.ID == id {
			return r
		}
	}
	panic("no rule " + id)
}

var all = []scanner.Rule{
	{
		ID: "malware.known", Category: scanner.CategoryMalware, Severity: critical,
		Title: "Known malicious package",
		Description: "The OpenSSF list of malicious packages names this version. Packages like this steal passwords, tokens and wallets, most of them already while they are being installed. " +
			"Every computer and CI job that installed it has to be treated as broken into.",
		Remediation: "Remove the package and delete node_modules. Then replace every password, token and key that was on a computer where it was installed, and look through recent logins and releases.",
		References:  []string{"https://github.com/ossf/malicious-packages"},
	},
	{
		ID: "malware.removed-version", Category: scanner.CategoryMalware, Severity: high,
		Title: "The registry no longer has this version",
		Description: "The lock file installs a version that was taken out of the npm registry. That happens when a release turns out to be malicious, and sometimes when the author withdraws it. " +
			"Either way a new install fails, and whoever still has it in a cache runs code that was withdrawn.",
		Remediation: "Find out why it was removed, move to a version that exists, and treat it as malicious until you know better.",
		References:  []string{"https://docs.npmjs.com/policies/unpublish"},
	},
	{
		ID: "malware.unknown-name", Category: scanner.CategoryMalware, Severity: high,
		Title: "No such package in the public registry",
		Description: "The project declares a package that the npm registry doesn't have, and no private registry is set up for it. Anybody can register the name and gets their code into your next install. " +
			"Names that an AI assistant made up and names of internal packages are taken over this way.",
		Remediation: "Correct the name. If it is an internal package, bind its scope to your own registry in .npmrc (@scope:registry=https://...) and list it under private in .packgo.yml.",
		References:  []string{"https://docs.npmjs.com/cli/using-npm/scope"},
	},

	{
		ID: "vuln.exploited", Category: scanner.CategoryVuln, Severity: critical,
		Title:       "Vulnerability that attackers are using",
		Description: "The US agency CISA lists this vulnerability because it has been used in real attacks. Fix it before anything else.",
		Remediation: "Move to the fixed version now. If there is none, take the package out or block the way to it.",
		References:  []string{"https://www.cisa.gov/known-exploited-vulnerabilities-catalog"},
	},
	{
		ID: "vuln.known", Category: scanner.CategoryVuln, Severity: medium,
		Title:       "Known vulnerability",
		Description: "A published advisory describes a security problem in the installed version.",
		Remediation: "Move to the fixed version.",
		References:  []string{"https://osv.dev"},
	},
	{
		ID: "vuln.go-version", Category: scanner.CategoryVuln, Severity: medium,
		Title:       "Go version with known vulnerabilities",
		Description: "The Go version of this module has known vulnerabilities in the standard library, which is built into every program. A newer patch release of Go fixes them without changes to the code.",
		Remediation: "Raise the go or toolchain line in go.mod, and the Go version in CI and in Dockerfiles.",
		References:  []string{"https://go.dev/doc/devel/release", "https://pkg.go.dev/vuln/"},
	},

	{
		ID: "supply.integrity-mismatch", Category: scanner.CategorySupply, Severity: critical,
		Title: "Checksum differs from the registry",
		Description: "The checksum in the lock file is not the one the registry gives for this version. Published versions never change, so the lock file was edited, or it was written against another server. " +
			"This is how a changed lock file smuggles in another package.",
		Remediation: "Don't install. Look at who changed the lock file, then write it again from the registry.",
		References:  []string{"https://docs.npmjs.com/cli/configuring-npm/package-lock-json"},
	},
	{
		ID: "supply.untrusted-source", Category: scanner.CategorySupply, Severity: high,
		Title: "Package comes from an unexpected address",
		Description: "The lock file fetches this package from another address than the registry the project uses. " +
			"Reviewers rarely read lock files, which makes this a known way to smuggle code into a project.",
		Remediation: "Check the address. If it is wrong, remove the entry and write the lock file again. If it is your own registry, name it in .npmrc.",
		References:  []string{"https://snyk.io/blog/why-npm-lockfiles-can-be-a-security-blindspot-for-injecting-malicious-modules/"},
		Equivalents: map[string]string{"lockfile-lint": "validate-host"},
	},
	{
		ID: "supply.provenance-lost", Category: scanner.CategorySupply, Severity: high,
		Title: "Release without the usual proof of origin",
		Description: "Earlier releases were published by the project's build job, which the registry can verify. This one was published by hand or with a token. " +
			"Stolen tokens leave exactly this trace, for example in the axios attack of March 2026. A project can also simply have changed how it publishes.",
		Remediation: "Stay on the previous release until the project confirms this one, or look through what changed in it.",
		References:  []string{"https://docs.npmjs.com/generating-provenance-statements"},
	},
	{
		ID: "supply.similar-name", Category: scanner.CategorySupply, Severity: high,
		Title:       "Name is one letter away from a popular package",
		Description: "The name of this little used package differs by one small mistake from a very popular one. Attackers register such names and wait for typing mistakes.",
		Remediation: "Check that you want this package and not the popular one. If it is right, add an ignore entry with the reason.",
		References:  []string{"https://docs.npmjs.com/threats-and-mitigations"},
	},
	{
		ID: "supply.fresh-release", Category: scanner.CategorySupply, Severity: medium,
		Title:       "Released only days ago",
		Description: "The lock file installs releases that are only a few days old. Most malicious releases are found and removed within that time, so those who wait don't get them.",
		Remediation: "Stay on the version before for a few days, unless you need a fix in the new one. A minimum release age in the package manager does this for you.",
		References:  []string{"https://docs.npmjs.com/cli/using-npm/config#min-release-age"},
	},
	{
		ID: "supply.git-dependency", Category: scanner.CategorySupply, Severity: medium,
		Title:       "Package comes from Git or a plain address",
		Description: "This package doesn't come from a registry. No service checks it for known vulnerabilities, nobody announces new versions, and the owner of the repository can change or delete it.",
		Remediation: "Use a published release if there is one. Otherwise pin the full commit and look at it from time to time.",
		References:  []string{"https://docs.npmjs.com/cli/configuring-npm/package-json#git-urls-as-dependencies"},
	},
	{
		ID: "supply.install-scripts", Category: scanner.CategorySupply, Severity: low,
		Title:       "Packages that run code while they are installed",
		Description: "These packages start a program of their own during npm install, with your rights and before you have used anything of them. Some need it to fetch or build a binary. It is also the way most malicious packages work.",
		Remediation: "Allow install scripts only for the packages that need them: allow-scripts in npm, allowBuilds in pnpm, trustedDependencies in Bun, or enableScripts: false in Yarn.",
		References:  []string{"https://docs.npmjs.com/cli/using-npm/scripts", "https://pnpm.io/settings#allowbuilds"},
	},
	{
		ID: "supply.replaced-module", Category: scanner.CategorySupply, Severity: low,
		Title:       "Module replaced by another one",
		Description: "A replace line in go.mod builds another module than the one the code names. Nobody who reads the imports sees that, and updates and security notices of the original don't reach the copy.",
		Remediation: "Go back to the original once it has the change you need. Write the reason next to the replace line until then.",
		References:  []string{"https://go.dev/ref/mod#go-mod-file-replace"},
	},
	{
		ID: "supply.no-cooldown", Category: scanner.CategorySupply, Severity: info,
		Title:       "No minimum age for new releases",
		Description: "The project's settings let the package manager install a release minutes after it was published. A waiting time of a few days keeps out most malicious releases, because they are usually gone by then.",
		Remediation: "Set a minimum release age in the project, so it holds for everybody and in CI.",
		References:  []string{"https://docs.npmjs.com/cli/using-npm/config#min-release-age", "https://pnpm.io/settings#minimumreleaseage"},
	},

	{
		ID: "upkeep.deprecated", Category: scanner.CategoryUpkeep, Severity: medium,
		Title:       "The author gave this package up",
		Description: "The author marked this version as deprecated: don't use it any more. It gets no fixes, not even for security problems.",
		Remediation: "Move to the package or version the author names.",
		References:  []string{"https://docs.npmjs.com/deprecating-and-undeprecating-packages-or-package-versions"},
	},
	{
		ID: "upkeep.retracted", Category: scanner.CategoryUpkeep, Severity: medium,
		Title:       "The author withdrew this version",
		Description: "The module's go.mod retracts the version you build. Authors do that for releases that are broken or were published by mistake.",
		Remediation: "Move to the newest version.",
		References:  []string{"https://go.dev/ref/mod#go-mod-file-retract"},
	},
	{
		ID: "upkeep.abandoned", Category: scanner.CategoryUpkeep, Severity: low,
		Title:       "Nobody looks after this package any more",
		Description: "The last release is more than three years old, and the source repository is archived or silent. When somebody finds a vulnerability, nobody will fix it.",
		Remediation: "Look for a maintained replacement before you need one in a hurry.",
		References:  []string{"https://github.com/ossf/scorecard/blob/main/docs/checks.md#maintained"},
	},
	{
		ID: "upkeep.major-behind", Category: scanner.CategoryUpkeep, Severity: low,
		Title:       "A new major version is out",
		Description: "There is a newer major version. Old major versions get fewer fixes and at some point none, and the longer you wait, the bigger the step.",
		Remediation: "Read the release notes and plan the update. It can need changes in your code.",
		References:  []string{"https://semver.org"},
	},
	{
		ID: "upkeep.behind", Category: scanner.CategoryUpkeep, Severity: info,
		Title:       "Updates that should not break anything",
		Description: "These packages have newer versions within the same major version, which by the rules of semantic versioning only add things and fix mistakes.",
		Remediation: "Update them together and run your tests.",
		References:  []string{"https://semver.org"},
	},
	{
		ID: "upkeep.built-in", Category: scanner.CategoryUpkeep, Severity: info,
		Title:       "The platform does this by itself now",
		Description: "JavaScript or Node.js has this built in today. Every package less is one less that can break or be taken over.",
		Remediation: "Use the built-in function when you touch the code next time.",
		References:  []string{"https://github.com/es-tooling/module-replacements"},
	},

	{
		ID: "hygiene.unused", Category: scanner.CategoryHygiene, Severity: medium,
		Title:       "Unused package",
		Description: "The project declares this package for production, but nothing in it uses the package: no import, no command, no setting. It is still installed everywhere, with everything it brings along, and its vulnerabilities become yours.",
		Remediation: "Remove it.",
		References:  []string{"https://docs.npmjs.com/cli/commands/npm-uninstall"},
		Equivalents: map[string]string{"knip": "dependencies", "depcheck": "dependencies"},
	},
	{
		ID: "hygiene.unused-dev", Category: scanner.CategoryHygiene, Severity: low,
		Title:       "Unused development package",
		Description: "The project declares this package for development, but nothing in it uses the package. It still runs on every developer's computer and in CI, where the passwords and tokens are.",
		Remediation: "Remove it.",
		References:  []string{"https://docs.npmjs.com/cli/commands/npm-uninstall"},
		Equivalents: map[string]string{"knip": "devDependencies", "depcheck": "devDependencies"},
	},
	{
		ID: "hygiene.unused-files", Category: scanner.CategoryHygiene, Severity: low,
		Title:       "Packages that only unused files need",
		Description: "The code imports these packages, but only in files that no other file of the project names. Often they came with a template or a component library. The packages are installed, and checked for vulnerabilities, for code that never runs.",
		Remediation: "Look at the files. If you don't need them, delete them, and then remove the packages.",
		References:  []string{"https://docs.npmjs.com/cli/commands/npm-uninstall"},
		Equivalents: map[string]string{"knip": "files"},
	},
	{
		ID: "hygiene.missing", Category: scanner.CategoryHygiene, Severity: medium,
		Title:       "Used but not declared",
		Description: "The code imports a package that package.json doesn't name. It only works as long as another package happens to bring it along. After an update, or with pnpm, the import fails, and until then nobody chose its version.",
		Remediation: "Declare it.",
		References:  []string{"https://rushjs.io/pages/advanced/phantom_deps/"},
		Equivalents: map[string]string{"knip": "unlisted", "depcheck": "missing"},
	},
	{
		ID: "hygiene.dev-in-production", Category: scanner.CategoryHygiene, Severity: medium,
		Title:       "Production code uses a development package",
		Description: "Code that runs in production imports a package from devDependencies. An install for production leaves these out, so the program stops with \"Cannot find module\".",
		Remediation: "Move it to dependencies.",
		References:  []string{"https://docs.npmjs.com/specifying-dependencies-and-devdependencies-in-a-package-json-file"},
	},
	{
		ID: "hygiene.only-in-tests", Category: scanner.CategoryHygiene, Severity: low,
		Title:       "Production package that only tests use",
		Description: "Only tests or build settings use this package, but it stands in dependencies. So it is installed in production too, with everything it brings along.",
		Remediation: "Move it to devDependencies.",
		References:  []string{"https://docs.npmjs.com/specifying-dependencies-and-devdependencies-in-a-package-json-file"},
	},
	{
		ID: "hygiene.duplicates", Category: scanner.CategoryHygiene, Severity: info,
		Title:       "Several major versions of the same package",
		Description: "The project installs more than one major version of these packages. That costs space, and a fix has to be made in each of them.",
		Remediation: "Update the packages that ask for the old version. npm dedupe joins what can be joined.",
		References:  []string{"https://docs.npmjs.com/cli/commands/npm-dedupe"},
	},

	{
		ID: "lockfile.missing", Category: scanner.CategoryLockfile, Severity: medium,
		Title:       "No lock file",
		Description: "The project declares packages but has no lock file. Every install can bring other versions, and nobody can say what exactly runs in production. PackGO then checks what is in node_modules, or else the versions that an install would bring today.",
		Remediation: "Create the lock file and commit it.",
		References:  []string{"https://docs.npmjs.com/cli/configuring-npm/package-lock-json"},
	},
	{
		ID: "lockfile.out-of-sync", Category: scanner.CategoryLockfile, Severity: medium,
		Title:       "Lock file doesn't match",
		Description: "The lock file doesn't fit what the project declares. A clean install stops with an error, or it installs something other than what was tested.",
		Remediation: "Write the lock file again and commit it together with the change.",
		References:  []string{"https://docs.npmjs.com/cli/commands/npm-ci"},
	},
	{
		ID: "lockfile.several", Category: scanner.CategoryLockfile, Severity: low,
		Title:       "Lock files of several package managers",
		Description: "The folder has lock files of more than one package manager. Only one of them is kept up to date, and whoever uses the other gets other versions.",
		Remediation: "Decide on one package manager, delete the other lock file, and name the choice in packageManager in package.json.",
		References:  []string{"https://nodejs.org/api/packages.html#packagemanager"},
	},
	{
		ID: "lockfile.loose-range", Category: scanner.CategoryLockfile, Severity: low,
		Title:       "Accepts any future version",
		Description: "The declared range has no upper limit. The next time the lock file is written, a new major version can come in that breaks the project.",
		Remediation: "Write a range with a limit, for example ^4.17.21.",
		References:  []string{"https://docs.npmjs.com/cli/configuring-npm/package-json#dependencies"},
	},
	{
		ID: "lockfile.untidy", Category: scanner.CategoryLockfile, Severity: low,
		Title:       "go.mod is not tidy",
		Description: "go.mod doesn't agree with what the code imports: a module it uses is missing or has a wrong // indirect mark.",
		Remediation: "Run go mod tidy.",
		References:  []string{"https://go.dev/ref/mod#go-mod-tidy"},
	},

	{
		ID: "license.not-allowed", Category: scanner.CategoryLicense, Severity: high,
		Title:       "License the project doesn't allow",
		Description: "The project's settings rule out this license.",
		Remediation: "Replace the package, or add an ignore entry with the reason if somebody has approved it.",
		References:  []string{"https://spdx.org/licenses/"},
	},
	{
		ID: "license.restrictive", Category: scanner.CategoryLicense, Severity: medium,
		Title:       "License with far-reaching conditions",
		Description: "This license can oblige you to publish your own source code even if users only reach the program over the network, or it forbids commercial or competing use.",
		Remediation: "Ask somebody who knows licenses, buy a commercial license, or replace the package.",
		References:  []string{"https://spdx.org/licenses/"},
	},
	{
		ID: "license.copyleft", Category: scanner.CategoryLicense, Severity: low,
		Title:       "GPL license",
		Description: "If you pass on a program that contains this package, the GPL can oblige you to pass on your own source code as well. A service that only runs on your own servers is usually not affected.",
		Remediation: "Check whether you hand the program to others. If so, replace the package or ask somebody who knows licenses.",
		References:  []string{"https://www.gnu.org/licenses/gpl-faq.html"},
	},
	{
		ID: "license.unknown", Category: scanner.CategoryLicense, Severity: info,
		Title:       "No license found",
		Description: "The registry names no known license for these packages. Without a license nobody but the author may use the code.",
		Remediation: "Look for a license file in the package, or ask the author.",
		References:  []string{"https://choosealicense.com/no-permission/"},
	},
}
