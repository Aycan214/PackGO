package rules

import (
	"fmt"
	"strings"
	"time"

	"golang.org/x/mod/module"
	gosemver "golang.org/x/mod/semver"

	"github.com/Aycan214/packgo/internal/facts"
	"github.com/Aycan214/packgo/internal/i18n"
	"github.com/Aycan214/packgo/internal/inventory"
	"github.com/Aycan214/packgo/internal/lists"
	"github.com/Aycan214/packgo/internal/scanner"
	"github.com/Aycan214/packgo/internal/semver"
	"github.com/Aycan214/packgo/internal/usage"
)

func compareGo(a, b string) int { return gosemver.Compare(a, b) }

func (r *run) upkeep() {
	var behind, transitive []scanner.PackageRef
	var behindAt, transitiveAt scanner.Place
	done := map[string]bool{} // one finding per name for what is about the name
	for _, pkg := range r.packages() {
		direct := r.Graph.IsDirect(pkg)
		if msg := r.deprecated(pkg); msg != "" {
			if direct {
				f := r.found("upkeep.deprecated", pkg)
				f.Evidence = msg
				r.add(f)
			} else {
				if len(transitive) == 0 {
					transitiveAt = r.at(pkg)
				}
				transitive = append(transitive, r.ref(pkg))
			}
		}
		if g := r.Facts.Go[pkg.Name]; g != nil && pkg.Ecosystem == inventory.Go {
			for _, x := range g.Retracted {
				if compareGo(pkg.Version, x.Low) >= 0 && compareGo(pkg.Version, x.High) <= 0 {
					f := r.found("upkeep.retracted", pkg)
					f.Evidence = scanner.Clean(x.Reason)
					if f.Evidence == "" {
						f.Evidence = i18n.T("the author gives no reason")
					}
					if compareGo(g.Latest, pkg.Version) > 0 {
						f.Remediation = i18n.Tf("Move to %s.", g.Latest)
						f.Fix = fixCommand(false, "go get %s@%s", pkg.Name, g.Latest)
					}
					r.add(f)
					break
				}
			}
		}
		if !direct {
			continue
		}
		latest, published := r.Facts.Newest(pkg.Ecosystem, pkg.Name)
		if latest == "" {
			continue
		}
		key := string(pkg.Ecosystem) + " " + pkg.Name
		switch jump := Jump(pkg.Ecosystem, pkg.Version, latest); jump {
		case "major":
			f := r.found("upkeep.major-behind", pkg)
			f.Evidence = i18n.Tf("the newest version is %s", latest)
			if !published.IsZero() {
				f.Evidence = i18n.Tf("the newest version is %s of %s", latest, published.Format("2006-01-02"))
			}
			r.add(f)
		case "minor", "patch":
			ref := r.ref(pkg)
			ref.Detail = latest
			if len(behind) == 0 {
				behindAt = r.at(pkg)
			}
			behind = append(behind, ref)
		}
		if major := r.Facts.Major[pkg.Name]; major.Path != "" && pkg.Ecosystem == inventory.Go {
			f := r.found("upkeep.major-behind", pkg)
			f.Evidence = i18n.Tf("the newest version is %s, with the import path %s", major.Version, major.Path)
			r.add(f)
		}
		if done[key] {
			continue
		}
		done[key] = true
		r.abandoned(pkg, latest, published)
		r.builtIn(pkg)
	}
	if len(behind) > 0 {
		for i := range behind {
			behind[i].Detail = i18n.Tf("newest: %s", behind[i].Detail)
		}
		r.add(r.group("upkeep.behind", behindAt, behind, "all"))
	}
	if len(transitive) > 0 {
		f := r.group("upkeep.deprecated", transitiveAt, transitive, "transitive")
		f.Title = i18n.Tf("Your packages bring along %d that their authors gave up", len(transitive))
		f.Description = i18n.T("These packages are marked as deprecated. You didn't choose them yourself; they come with the packages you use.")
		f.Remediation = i18n.T("Update the packages that need them. If the newest version still does, tell its author.")
		adjust(&f, -1, i18n.T("other packages bring them along"))
		r.add(f)
	}
}

func (r *run) deprecated(pkg *inventory.Package) string {
	msg := pkg.Deprecated
	if v := r.Facts.NPM[pkg.ID()]; v != nil {
		msg = v.Deprecated // the registry knows better than an old lock file
	} else if i := r.Facts.Infos[facts.Key(pkg)]; i.Known && pkg.Ecosystem == inventory.NPM {
		msg = i.Deprecated
	}
	if g := r.Facts.Go[pkg.Name]; g != nil && pkg.Ecosystem == inventory.Go {
		msg = g.Deprecated
	}
	return scanner.Clean(msg)
}

// Jump says how far apart two versions are: "major", "minor", "patch" or ""
// if the second is not newer.
func Jump(eco inventory.Ecosystem, from, to string) string {
	if eco == inventory.Go {
		if compareGo(to, from) <= 0 {
			return ""
		}
		if gosemver.Major(from) != gosemver.Major(to) {
			return "major"
		}
		from, to = strings.TrimSuffix(from, "+incompatible"), strings.TrimSuffix(to, "+incompatible")
	}
	a, ok1 := semver.Parse(from)
	b, ok2 := semver.Parse(to)
	switch {
	case !ok1 || !ok2 || b.Compare(a) <= 0:
		return ""
	case a.Major != b.Major:
		return "major"
	case eco == inventory.NPM && a.Major == 0 && (a.Minor != b.Minor || a.Minor == 0 && a.Patch != b.Patch):
		return "major" // before 1.0.0 every such step may break something
	case a.Minor != b.Minor:
		return "minor"
	}
	return "patch"
}

func (r *run) abandoned(pkg *inventory.Package, latest string, published time.Time) {
	if published.IsZero() || r.Options.Now.Sub(published) < facts.Stale || strings.HasPrefix(pkg.Name, "@types/") {
		return
	}
	if r.deprecated(pkg) != "" {
		return // said already, and by the author
	}
	if _, _, versioned := module.SplitPathVersion(pkg.Name); versioned && pkg.Ecosystem == inventory.Go && r.Facts.Major[pkg.Name].Path != "" {
		return // an old major version; the new one is reported
	}
	id := r.Facts.Repo(pkg.Ecosystem, pkg.Name)
	repo := r.Facts.Repos[id]
	if !repo.Known || !repo.Archived && !repo.Quiet {
		return
	}
	f := r.found("upkeep.abandoned", pkg)
	f.Confidence = scanner.ConfidenceLikely
	years := fmt.Sprintf("%.0f", r.Options.Now.Sub(published).Hours()/24/365)
	if repo.Archived {
		f.Evidence = i18n.Tf("last release %s, %s years ago (%s); its repository %s is archived", published.Format("2006-01-02"), years, latest, id)
	} else {
		f.Evidence = i18n.Tf("last release %s, %s years ago (%s); no activity in %s for 90 days", published.Format("2006-01-02"), years, latest, id)
		adjust(&f, -1, i18n.T("a small package can also simply be finished"))
	}
	r.add(f)
}

func (r *run) builtIn(pkg *inventory.Package) {
	if pkg.Ecosystem != inventory.NPM {
		return
	}
	b, ok := lists.BuiltIn(pkg.Name)
	if !ok {
		return
	}
	// Every Node.js version that still gets fixes has what came with 20.
	oldest, need := "20.0.0", b.Since
	for _, d := range r.Graph.Direct(pkg) {
		if u := r.NPM[d.Manifest]; u != nil && u.Uses[d.Dep.Name] != nil && u.Uses[d.Dep.Name].Verdict == usage.Unused {
			return // to be removed anyway
		}
	}
	if c, ok := semver.Compare(need, oldest); !ok || c > 0 {
		return
	}
	f := r.found("upkeep.built-in", pkg)
	f.Confidence = scanner.ConfidenceLikely
	f.Evidence = i18n.Tf("%s, in Node.js since %s", b.Instead, b.Since)
	if b.URL != "" {
		f.References = append([]string{b.URL}, f.References...)
	}
	r.add(f)
}
