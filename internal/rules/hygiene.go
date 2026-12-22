package rules

import (
	"regexp"
	"slices"
	"strings"

	"github.com/Aycan214/packgo/internal/i18n"
	"github.com/Aycan214/packgo/internal/inventory"
	"github.com/Aycan214/packgo/internal/scanner"
	"github.com/Aycan214/packgo/internal/semver"
	"github.com/Aycan214/packgo/internal/usage"
)

func (r *run) hygiene() {
	for _, m := range r.Project.Manifests {
		if u := r.NPM[m]; u != nil {
			r.npmUsage(m, u)
		}
		if g := r.Go[m]; g != nil {
			r.goUsage(m, g)
		}
	}
	r.duplicates()
}

func (r *run) npmUsage(m *inventory.Manifest, res *usage.Result) {
	var unclear, idle []scanner.PackageRef
	var idleFiles []string
	for _, d := range m.Deps {
		u := res.Uses[d.Name]
		if u == nil || u.Dep != d || matches(r.Options.Keep, d.Name) || r.Options.Production && d.Group == inventory.Dev {
			continue
		}
		switch u.Verdict {
		case usage.Unused, usage.ProbablyUnused:
			if d.Group == inventory.Peer {
				continue
			}
			id := "hygiene.unused"
			if d.Group == inventory.Dev {
				id = "hygiene.unused-dev"
			}
			f := r.declared(id, m, d)
			f.Evidence = i18n.Tf("its name stands nowhere in the %d source file(s) that were read, only in package.json", res.Sources)
			if u.Verdict == usage.ProbablyUnused {
				f.Confidence = scanner.ConfidenceLikely
				if len(u.Docs) > 0 && u.ByHand {
					f.Confidence = scanner.ConfidenceReview
				}
				f.Evidence = i18n.Tf(u.Reason, u.Args...)
				for _, p := range u.Docs {
					f.Places = append(f.Places, scanner.Place(p))
				}
			}
			f.Fix = fixCommand(f.Confidence != scanner.ConfidenceReview, "%s", Remove(m, d.Name))
			r.add(f)
		case usage.Unclear:
			ref := *r.declared("hygiene.unused", m, d).Package
			ref.Detail = i18n.Tf(u.Reason, u.Args...)
			unclear = append(unclear, ref)
		default:
			if len(u.Idle) == 0 || d.Group == inventory.Peer {
				r.misplaced(m, res, d, u)
				continue
			}
			ref := *r.declared("hygiene.unused-files", m, d).Package
			ref.Detail = u.Idle[0]
			if n := len(u.Idle) - 1; n > 0 {
				ref.Detail = i18n.Tf("%s and %d more", u.Idle[0], n)
			}
			idle = append(idle, ref)
			idleFiles = append(idleFiles, u.Idle...)
		}
	}
	if len(idle) > 0 {
		f := r.group("hygiene.unused-files", scanner.Place{File: m.Path}, idle, m.Dir)
		f.Confidence = scanner.ConfidenceLikely
		slices.Sort(idleFiles)
		for _, p := range slices.Compact(idleFiles) {
			f.Places = append(f.Places, scanner.Place{File: p})
		}
		r.add(f)
	}
	if len(unclear) > 0 {
		f := r.group("hygiene.unused", scanner.Place{File: m.Path}, unclear, m.Dir, "unclear")
		f.Title = i18n.Tf("PackGO can't tell whether %d package(s) are used", len(unclear))
		f.Description = i18n.T("The code doesn't import these packages, but something hints at a use that PackGO can't follow, for example a tool that loads them by itself.")
		f.Remediation = i18n.T("Look at them once. Those you need can go under keep in .packgo.yml.")
		if g := res.Gone; g != nil && !g.Maybe {
			f.Description = i18n.Tf("Source code of the project is missing in this folder: %s. The missing part may use these packages.", i18n.Tf(g.Reason, g.Args...))
			f.Remediation = i18n.Tf("Get the whole project first (%s), then run PackGO again.", i18n.T(g.Fix))
		}
		f.Confidence = scanner.ConfidenceReview
		short := slices.Clone(f.Packages)
		for i := range short {
			short[i].Detail, short[i].Version = "", ""
		}
		f.Evidence = names(short, 6)
		adjust(&f, -2, i18n.T("PackGO found a possible use"))
		r.add(f)
	}
	for _, miss := range res.Missing {
		if matches(r.Options.Keep, miss.Name) {
			continue
		}
		f := scanner.NewFinding(rule("hygiene.missing"), scanner.Place(miss.Places[0]), "npm", miss.Name, m.Dir)
		f.Title += ": " + scanner.Clean(miss.Name)
		f.Package = &scanner.PackageRef{Ecosystem: "npm", Name: scanner.Clean(miss.Name), Scope: "production", PURL: PURL(inventory.NPM, miss.Name, "")}
		f.Confidence = scanner.ConfidenceLikely
		f.Evidence = i18n.Tf("%s doesn't name it, and no other package brings it along", m.Path)
		if miss.Locked != nil {
			f.Package.Version = scanner.Clean(miss.Locked.Version)
			f.Evidence = i18n.Tf("%s doesn't name it; it is only there because another package brings version %s along", m.Path, f.Package.Version)
		}
		if miss.Unsure != "" {
			f.Confidence = scanner.ConfidenceReview
			f.Evidence += "; " + i18n.T(miss.Unsure)
		}
		if !miss.Shipped {
			adjust(&f, -1, i18n.T("only build scripts and settings import it"))
		}
		for _, p := range miss.Places[1:] {
			f.Places = append(f.Places, scanner.Place(p))
		}
		f.Fix = fixCommand(false, "%s", Add(m, miss.Name, f.Package.Version))
		r.add(f)
	}
}

// misplaced looks at packages that are used, but stand in the wrong list.
// With a bundler the lists make no difference to what runs in production.
func (r *run) misplaced(m *inventory.Manifest, res *usage.Result, d *inventory.Dependency, u *usage.Use) {
	if res.Bundler != "" || slices.Contains(d.Also, inventory.Peer) {
		return
	}
	switch {
	case d.Group == inventory.Dev && len(u.Code) > 0 && !slices.Contains(d.Also, inventory.Prod) && !slices.Contains(d.Also, inventory.Optional):
		f := r.declared("hygiene.dev-in-production", m, d)
		f.Confidence = scanner.ConfidenceLikely
		if !m.NPM.PublishesCode && !startsWithNode(m) {
			// Nothing says that the code runs without the development packages.
			f.Confidence = scanner.ConfidenceReview
			adjust(&f, -1, i18n.T("no start script runs the code, and the package is not published"))
		}
		f.Evidence = i18n.Tf("imported in %s", scanner.Place(u.Code[0]).String())
		for _, p := range u.Code {
			f.Places = append(f.Places, scanner.Place(p))
		}
		f.Fix = fixCommand(true, "%s", Add(m, d.Name, f.Package.Version))
		r.add(f)
	case d.Group == inventory.Prod && len(u.Tests) > 0 && len(u.Code)+len(u.Types)+len(u.Other)+len(u.Mentions) == 0:
		f := r.declared("hygiene.only-in-tests", m, d)
		f.Confidence = scanner.ConfidenceLikely
		if res.Gone != nil {
			f.Confidence = scanner.ConfidenceReview
		}
		f.Evidence = i18n.Tf("only imported in %s", scanner.Place(u.Tests[0]).String())
		if len(u.Tests) > 1 {
			f.Evidence = i18n.Tf("only imported in %s and other tests or settings", scanner.Place(u.Tests[0]).String())
		}
		for _, p := range u.Tests {
			f.Places = append(f.Places, scanner.Place(p))
		}
		f.Fix = fixCommand(true, "%s", AddDev(m, d.Name, f.Package.Version))
		r.add(f)
	}
}

var nodeStart = regexp.MustCompile(`(^|[\s;&|])node\s`)

// startsWithNode reports whether the project runs its own code in production.
func startsWithNode(m *inventory.Manifest) bool {
	return slices.ContainsFunc(m.NPM.Scripts, func(s inventory.Script) bool {
		return (s.Name == "start" || strings.HasPrefix(s.Name, "start:prod") || s.Name == "serve" || s.Name == "server") && nodeStart.MatchString(s.Command)
	})
}

func (r *run) goUsage(m *inventory.Manifest, g *usage.GoResult) {
	var untidy []scanner.PackageRef
	at := scanner.Place{File: m.Path}
	for _, d := range m.Deps {
		u := g.Uses[d.Name]
		if u == nil || matches(r.Options.Keep, d.Name) {
			continue
		}
		ref := *r.declared("lockfile.untidy", m, d).Package
		switch {
		case u.Verdict == usage.Unused || u.Verdict == usage.ProbablyUnused:
			f := r.declared("hygiene.unused", m, d)
			f.Evidence = i18n.Tf("none of the %d Go files imports it; go mod tidy removes it, or marks it as indirect if another module needs it", g.Sources)
			if u.Verdict == usage.ProbablyUnused {
				f.Confidence = scanner.ConfidenceReview
				f.Evidence = i18n.Tf("none of the %d Go files imports it, but %s", g.Sources, i18n.Tf(u.Reason, u.Args...))
			}
			f.Fix = fixCommand(false, "go mod tidy")
			r.add(f)
		case d.Group == inventory.Indirect && len(u.Code)+len(u.Tests) > 0:
			ref.Detail = i18n.Tf("marked as indirect, but imported in %s", scanner.Place(append(slices.Clone(u.Code), u.Tests...)[0]).String())
			if len(untidy) == 0 {
				at.Line = d.Line
			}
			untidy = append(untidy, ref)
		}
	}
	for _, miss := range g.Missing {
		untidy = append(untidy, scanner.PackageRef{Ecosystem: "Go", Name: miss.Name, Detail: i18n.Tf("not in go.mod, but imported in %s", scanner.Place(miss.Places[0]).String())})
	}
	if len(untidy) > 0 {
		f := r.group("lockfile.untidy", at, untidy, m.Dir)
		f.Fix = fixCommand(false, "go mod tidy")
		r.add(f)
	}
}

func (r *run) duplicates() {
	type entry struct {
		pkgs   []*inventory.Package
		majors map[uint64]string
	}
	byName := map[string]*entry{}
	var order []string
	for _, pkg := range r.packages() {
		v, ok := semver.Parse(pkg.Version)
		if pkg.Ecosystem != inventory.NPM || r.scope(pkg) == development || !ok {
			continue
		}
		e := byName[pkg.Name]
		if e == nil {
			e = &entry{majors: map[uint64]string{}}
			byName[pkg.Name] = e
			order = append(order, pkg.Name)
		}
		e.pkgs = append(e.pkgs, pkg)
		e.majors[v.Major] = pkg.Version
	}
	var list []scanner.PackageRef
	for _, name := range order {
		e := byName[name]
		if len(e.majors) < 2 {
			continue
		}
		var versions []string
		for _, p := range e.pkgs {
			if !slices.Contains(versions, p.Version) {
				versions = append(versions, p.Version)
			}
		}
		ref := r.ref(e.pkgs[0])
		ref.Version, ref.PURL, ref.Path, ref.Detail = "", PURL(inventory.NPM, name, ""), nil, strings.Join(versions, ", ")
		list = append(list, ref)
	}
	if len(list) > 0 {
		r.add(r.group("hygiene.duplicates", scanner.Place{File: byName[order[0]].pkgs[0].Lock.Path}, list, "all"))
	}
}

// Remove is the command that takes a package out.
func Remove(m *inventory.Manifest, name string) string {
	return in(m, map[string]string{"npm": "npm uninstall ", "yarn": "yarn remove ", "pnpm": "pnpm remove ", "bun": "bun remove ", "go": "go mod edit -droprequire="}[Manager(m)]+name)
}

// Add is the command that declares a package for production.
func Add(m *inventory.Manifest, name, version string) string {
	return in(m, map[string]string{"npm": "npm install ", "yarn": "yarn add ", "pnpm": "pnpm add ", "bun": "bun add ", "go": "go get "}[Manager(m)]+spec(m, name, version))
}

// AddDev is the command that declares a package for development.
func AddDev(m *inventory.Manifest, name, version string) string {
	return in(m, map[string]string{"npm": "npm install --save-dev ", "yarn": "yarn add --dev ", "pnpm": "pnpm add --save-dev ", "bun": "bun add --dev ", "go": "go get "}[Manager(m)]+spec(m, name, version))
}

func spec(m *inventory.Manifest, name, version string) string {
	switch {
	case version == "":
		return name
	case m.Ecosystem == inventory.Go:
		return name + "@" + version
	}
	return name + "@^" + version
}

// in makes a command run for the right package of a monorepo.
func in(m *inventory.Manifest, command string) string {
	if m.Dir == "" || strings.ContainsAny(m.Dir, " '\"$`;&|<>()") {
		return command
	}
	tool, rest, _ := strings.Cut(command, " ")
	switch {
	case tool == "npm" && m.Parent != nil:
		return "npm " + rest + " -w " + m.Dir
	case tool == "npm":
		return "npm --prefix " + m.Dir + " " + rest
	case tool == "pnpm":
		return "pnpm -C " + m.Dir + " " + rest
	case tool == "yarn" || tool == "bun":
		return tool + " --cwd " + m.Dir + " " + rest
	case tool == "go":
		return "go -C " + m.Dir + " " + rest
	}
	return command
}

// Tidy is the command that puts go.mod in order.
func Tidy(m *inventory.Manifest) string { return in(m, "go mod tidy") }

// GoGet is the command that moves modules to a version, each as
// "module@version".
func GoGet(m *inventory.Manifest, mods ...string) string {
	return in(m, "go get "+strings.Join(mods, " "))
}

// Upgrade is the command that moves a declared package to a version.
func Upgrade(m *inventory.Manifest, d *inventory.Dependency, version string) string {
	if m.Ecosystem == inventory.Go {
		return GoGet(m, d.Name+"@"+version)
	}
	if d.Group == inventory.Dev {
		return AddDev(m, d.Name, version)
	}
	return Add(m, d.Name, version)
}

// Target is a declared package and the version it should move to.
type Target struct {
	Dep     *inventory.Dependency
	Version string
}

// Upgrades are the commands that move packages of a manifest at once.
func Upgrades(m *inventory.Manifest, list []Target) []string {
	var prod, dev []string
	for _, t := range list {
		s := spec(m, t.Dep.Name, t.Version)
		if t.Dep.Group == inventory.Dev {
			dev = append(dev, s)
		} else {
			prod = append(prod, s)
		}
	}
	if len(prod) > 0 && len(dev) > 0 && Manager(m) == "npm" {
		// npm leaves declared packages in their list, and refuses two commands
		// for packages that need each other.
		return []string{Add(m, strings.Join(append(prod, dev...), " "), "")}
	}
	var out []string
	if len(prod) > 0 {
		out = append(out, Add(m, strings.Join(prod, " "), ""))
	}
	if len(dev) > 0 {
		out = append(out, AddDev(m, strings.Join(dev, " "), ""))
	}
	return out
}

// UpdateAll is the command that updates everything within its range.
func UpdateAll(m *inventory.Manifest) string {
	switch Manager(m) {
	case "yarn":
		if berry(m) {
			return "yarn up --recursive '*'"
		}
		return in(m, "yarn upgrade")
	case "pnpm":
		return in(m, "pnpm update --recursive")
	case "bun":
		return in(m, "bun update")
	}
	return in(m, "npm update")
}

// Override says how to force versions on packages that ask for older ones.
// entries are JSON members, "name": "range".
func Override(m *inventory.Manifest, entries string) string {
	switch Manager(m) {
	case "yarn":
		return i18n.Tf("in package.json: %s", `"resolutions": {`+entries+`}`)
	case "pnpm":
		return i18n.Tf("in pnpm-workspace.yaml: %s", `overrides: {`+entries+`}`)
	}
	return i18n.Tf("in package.json: %s", `"overrides": {`+entries+`}`)
}
