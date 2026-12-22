package facts

import (
	"context"
	"errors"
	"slices"
	"sync/atomic"

	"github.com/Aycan214/packgo/internal/httpx"
	"github.com/Aycan214/packgo/internal/inventory"
	"github.com/Aycan214/packgo/internal/registry"
)

// aboutAll are the rules that need what only the npm registry knows about
// every version: checksums, commands, peers, scripts, provenance. aboutNewest
// are those that compare with the newest version.
var (
	aboutAll = []string{"supply.integrity-mismatch", "supply.install-scripts", "supply.provenance-lost", "upkeep.deprecated", "upkeep.built-in",
		"license.copyleft", "license.not-allowed", "license.restrictive", "license.unknown",
		"hygiene.dev-in-production", "hygiene.duplicates", "hygiene.missing", "hygiene.only-in-tests", "hygiene.unused", "hygiene.unused-dev", "hygiene.unused-files"}
	aboutNewest = []string{"upkeep.abandoned", "upkeep.behind", "upkeep.built-in", "upkeep.deprecated", "upkeep.major-behind", "upkeep.retracted"}
)

// advise remembers why a suggestion could not be made as well as usual.
func (f *Facts) advise(err error) {
	if err != nil && !errors.Is(err, httpx.ErrNotFound) && !errors.Is(err, registry.ErrHeld) && !errors.Is(err, registry.ErrNoTree) {
		f.fail(Advice, err)
	}
}

// Current is the newest version of an npm package that a suggestion is about.
// Packages that no rule asked about are looked up now.
func (f *Facts) Current(ctx context.Context, name string) string {
	f.mu.Lock()
	version, known := f.newer[name]
	if v := f.Latest[name]; v != nil {
		version, known = v.Version, true
	}
	f.mu.Unlock()
	if known {
		return version
	}
	version, err := f.Client.NPMNewest(ctx, name)
	f.advise(err)
	f.mu.Lock()
	defer f.mu.Unlock()
	f.newer[name] = version
	return version
}

// Releases lists the versions of a package, for a suggestion.
func (f *Facts) Releases(ctx context.Context, eco inventory.Ecosystem, name string) []registry.Release {
	list, err := f.Client.Releases(ctx, eco, name)
	f.advise(err)
	return list
}

// Version is what the registry says about one version, for a suggestion; nil
// if there is no answer.
func (f *Facts) Version(ctx context.Context, name, version string) *registry.NPMVersion {
	v, err := f.Client.NPMVersion(ctx, name, version)
	f.advise(err)
	return v
}

// Tree is what a fresh install of an npm package brings, for a suggestion;
// nil if nobody knows.
func (f *Facts) Tree(ctx context.Context, name, version string) map[string][]string {
	tree, err := f.Client.Tree(ctx, name, version)
	f.advise(err)
	return tree
}

// Details asks the registry about packages that no rule had a question about
// so far. It reports whether something new came in.
func (f *Facts) Details(ctx context.Context, list []*inventory.Package) bool {
	seen := map[string]bool{}
	list = slices.DeleteFunc(slices.Clone(list), func(pkg *inventory.Package) bool {
		_, private := f.Private[pkg]
		_, gone := f.Gone[pkg.ID()]
		skip := private || gone || seen[pkg.ID()] || f.NPM[pkg.ID()] != nil || pkg.Ecosystem != inventory.NPM || pkg.Version == ""
		seen[pkg.ID()] = true
		return skip
	})
	var fresh atomic.Bool
	_ = httpx.Each(ctx, len(list), func(i int) error {
		if v := f.Version(ctx, list[i].Name, list[i].Version); v != nil {
			f.mu.Lock()
			f.NPM[list[i].ID()] = v
			f.mu.Unlock()
			fresh.Store(true)
		}
		return nil
	})
	return fresh.Load()
}
