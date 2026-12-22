// Package gomod reads go.mod and go.sum. It never runs the go command.
package gomod

import (
	"errors"
	"path"
	"strconv"
	"strings"

	"golang.org/x/mod/modfile"

	"github.com/Aycan214/packgo/internal/inventory"
)

// Parse reads a go.mod. dir is its folder relative to the project root.
func Parse(data []byte, file, dir string) *inventory.Manifest {
	m := &inventory.Manifest{Ecosystem: inventory.Go, Path: file, Dir: dir, Private: true, Go: &inventory.GoManifest{}}
	f, err := modfile.Parse(file, data, nil)
	if err != nil {
		var list modfile.ErrorList
		if errors.As(err, &list) && len(list) > 0 {
			err = errors.New(strings.TrimPrefix(list[0].Error(), file+":"))
			m.Problem = "line " + err.Error()
			return m
		}
		m.Problem = err.Error()
		return m
	}
	g := m.Go
	if f.Module != nil {
		m.Name = f.Module.Mod.Path
	}
	if f.Go != nil {
		g.GoVersion, g.GoLine = f.Go.Version, f.Go.Syntax.Start.Line
	}
	if f.Toolchain != nil {
		g.Toolchain = strings.TrimPrefix(f.Toolchain.Name, "go")
		g.GoLine = f.Toolchain.Syntax.Start.Line
	}
	for _, t := range f.Tool {
		g.Tools = append(g.Tools, t.Path)
	}
	for _, r := range f.Replace {
		g.Replaces = append(g.Replaces, inventory.Replace{Old: r.Old.Path, OldVersion: r.Old.Version, New: r.New.Path, NewVersion: r.New.Version, Line: r.Syntax.Start.Line})
	}
	g.Excludes = len(f.Exclude)
	for _, r := range f.Require {
		d := &inventory.Dependency{Name: r.Mod.Path, Real: r.Mod.Path, Range: r.Mod.Version, Group: inventory.Prod, Line: r.Syntax.Start.Line, Source: inventory.FromRegistry}
		if r.Indirect {
			d.Group = inventory.Indirect
		}
		m.Deps = append(m.Deps, d)
	}
	return m
}

// ReplaceFor returns the replace directive that applies to a module, or nil.
func ReplaceFor(g *inventory.GoManifest, name, version string) *inventory.Replace {
	var any *inventory.Replace
	for i := range g.Replaces {
		r := &g.Replaces[i]
		if r.Old != name {
			continue
		}
		if r.OldVersion == version {
			return r
		}
		if r.OldVersion == "" {
			any = r
		}
	}
	return any
}

// IsLocal reports whether a replace points to a folder.
func IsLocal(r *inventory.Replace) bool { return r != nil && r.NewVersion == "" }

// Lock builds the list of modules a build uses. go.mod already names exact
// versions; go.sum (which may be nil) adds the checksums.
func Lock(m *inventory.Manifest, sum []byte, file string) *inventory.Lockfile {
	l := &inventory.Lockfile{Path: file, Kind: path.Base(file), Importers: map[string]map[string]inventory.Resolution{}}
	sums := map[string]string{}
	line := 0
	for text := range strings.Lines(string(sum)) {
		line++
		f := strings.Fields(text)
		if len(f) == 0 {
			continue
		}
		if len(f) != 3 {
			l.Problem = "line " + strconv.Itoa(line) + ": expected module, version and checksum"
			if strings.HasPrefix(text, "<<<<<<<") || strings.HasPrefix(text, "=======") || strings.HasPrefix(text, ">>>>>>>") {
				l.Problem = "it still has Git merge conflict markers (<<<<<<<)"
			}
			l.Fix = "Delete the bad lines and run go mod tidy."
			break
		}
		sums[f[0]+"@"+f[1]] = f[2]
	}
	for _, d := range m.Deps {
		name, version, src := d.Name, d.Range, inventory.FromRegistry
		if r := ReplaceFor(m.Go, name, version); r != nil {
			if IsLocal(r) {
				d.Source = inventory.FromPath
				continue
			}
			name, version = r.New, r.NewVersion
		}
		p := &inventory.Package{Ecosystem: inventory.Go, Name: name, Version: version, Source: src, Integrity: sums[name+"@"+version], Lock: l, Line: d.Line, Key: name}
		d.Package = p
		l.Packages = append(l.Packages, p)
	}
	return l
}

// ParseWork reads the folders a go.work file uses.
func ParseWork(data []byte) ([]string, error) {
	f, err := modfile.ParseWork("go.work", data, nil)
	if err != nil {
		return nil, err
	}
	var out []string
	for _, u := range f.Use {
		out = append(out, path.Clean(strings.ReplaceAll(u.Path, `\`, "/")))
	}
	return out, nil
}
