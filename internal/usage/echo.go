package usage

import (
	"context"
	"path"
	"regexp"
	"slices"
	"strings"
	"sync"

	"github.com/Aycan214/packgo/internal/inventory"
)

// echoes takes a last look before a package is called unused: its name must
// not stand anywhere in the project where it could mean a use. A script in
// another folder can read node_modules/harfbuzzjs, and a CI job can run
// "npx ovsx". Documentation doesn't count.
func (a *analysis) echoes(ctx context.Context) error {
	type claim struct {
		*Use
		m *inventory.Manifest
	}
	open := map[string][]claim{}
	for m, r := range a.results {
		for name, u := range r.Uses {
			if (u.Verdict == Unused || u.Verdict == ProbablyUnused) && u.shadow.File == "" {
				open[name] = append(open[name], claim{u, m})
			}
		}
	}
	if len(open) == 0 {
		return nil
	}
	var names []string
	for name := range open {
		names = append(names, name)
	}
	slices.Sort(names)

	type hit struct {
		name string
		at   Place
	}
	files := a.t.Files
	found := make([][]hit, len(files))
	next := make(chan int)
	var wg sync.WaitGroup
	for range 4 {
		wg.Go(func() {
			for i := range next {
				kind := classify(files[i].Path)
				if kind == kindSkip || kind == kindDocs || listFile.MatchString(files[i].Path) {
					continue
				}
				// Large files too: they were too much for the first look.
				data, err := a.t.Read(files[i].Path)
				if err != nil {
					found[i] = append(found[i], hit{"", Place{File: files[i].Path}})
					continue
				}
				if isBinary(data) {
					continue
				}
				text := string(data)
				for _, name := range names {
					if at := echo(text, name, kind == kindShell); at >= 0 {
						found[i] = append(found[i], hit{name, Place{files[i].Path, 1 + strings.Count(text[:at], "\n")}})
					}
				}
			}
		})
	}
	for i := range files {
		if ctx.Err() != nil {
			break
		}
		next <- i
	}
	close(next)
	wg.Wait()
	for _, hits := range found {
		for _, h := range hits {
			if h.name == "" { // nobody knows what stands in there
				for _, list := range open {
					for _, u := range list {
						if u.Verdict != Unclear {
							u.Verdict, u.Reason, u.Args = Unclear, "%s could not be read, and it may use the package", []any{h.at.File}
						}
					}
				}
				continue
			}
			ms, _ := a.owners(h.at.File)
			for _, u := range open[h.name] {
				if len(ms) > 0 && ms[0] != u.m && !a.packs(u.m, ms[0]) && a.declaresApart(ms[0], u.m, h.name) && a.uses(ms[0], h.name) || h.name == "tsx" && path.Base(h.at.File) == "components.json" {
					continue // it means the other one's, or a setting of shadcn
				}
				if u.Verdict == Unclear || slices.ContainsFunc(u.Docs, func(p Place) bool { return p.File == h.at.File }) {
					continue // that comment is known already
				}
				u.Verdict, u.Reason, u.Args = Unclear, "%s names it, but not as an import", []any{h.at.File}
			}
		}
	}
	return ctx.Err()
}

// uses reports whether a part of the project has a use for the package itself.
func (a *analysis) uses(m *inventory.Manifest, name string) bool {
	r := a.results[m]
	return r != nil && r.Uses[name] != nil && r.Uses[name].Verdict == Used
}

var runner = regexp.MustCompile(`(?m)(^|[;&|(]|\b(?:npx|bunx|exec|dlx|x|yarn|pnpm|run|sudo|run:|-))\s*$`)

// echo finds a name in a text where it can mean the package: on its own in
// quotes, behind node_modules, or as a command. A name that is no ordinary
// word counts wherever it stands alone.
func echo(text, name string, shell bool) int {
	for from := 0; ; {
		i := strings.Index(text[from:], name)
		if i < 0 {
			return -1
		}
		i += from
		from = i + len(name)
		before, after := text[max(0, i-40):i], text[from:min(len(text), from+1)]
		if after != "" && nameChar(after[0]) && !strings.HasPrefix(text[from:], ". ") {
			continue
		}
		last := byte(' ')
		if before != "" {
			last = before[len(before)-1]
		}
		switch {
		case strings.HasSuffix(before, "node_modules/"), strings.HasSuffix(before, "node_modules/.bin/"), strings.HasSuffix(before, `node_modules\`):
			return i
		case strings.IndexByte("\"'`", last) >= 0 && after != "" && (after[0] == last || after[0] == '/'):
			return i
		case last == '/' || last == '@' || last == '\\' || nameChar(last):
		case !plainWord(name):
			return i
		case shell && runner.MatchString(before):
			return i
		}
	}
}

func nameChar(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '_' || c == '.'
}
