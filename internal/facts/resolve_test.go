package facts

import (
	"slices"
	"strings"
	"testing"

	"github.com/Aycan214/packgo/internal/httpx"
	"github.com/Aycan214/packgo/internal/inventory"
	"github.com/Aycan214/packgo/internal/project"
	"github.com/Aycan214/packgo/internal/registry"
	"github.com/Aycan214/packgo/internal/testnet"
)

func TestChoose(t *testing.T) {
	p := &registry.NPMPackage{Tags: map[string]string{"latest": "2.1.0", "next": "3.0.0-rc.1"}, Versions: map[string]*registry.NPMChoice{
		"1.0.0": {}, "1.1.0": {Deprecated: "broken"}, "2.0.0": {}, "2.1.0": {}, "2.2.0": {}, "0.9.0": {Deprecated: "old"}, "3.0.0-rc.1": {}}}
	for rng, want := range map[string]string{
		"^1.0.0": "1.0.0", // not the deprecated one
		"1.1.0":  "1.1.0", // unless nothing else fits
		"^2.0.0": "2.1.0", // what is tagged, not the highest
		"^2.2.0": "2.2.0",
		"*":      "2.1.0",
		"":       "2.1.0",
		"latest": "2.1.0",
		"next":   "3.0.0-rc.1",
		"^0.9.0": "0.9.0",
		"^4.0.0": "",
		"nope":   "",
	} {
		if got := choose(p, rng); got != want {
			t.Errorf("%q: %q, want %q", rng, got, want)
		}
	}
}

func TestWorkOut(t *testing.T) {
	d := func(kv ...string) map[string]string {
		out := map[string]string{}
		for i := 0; i < len(kv); i += 2 {
			out[kv[i]] = kv[i+1]
		}
		return out
	}
	w := &testnet.World{NPM: map[string]map[string]testnet.Version{
		"a":      {"1.0.0": {Deps: d("shared", "^1.0.0", "old", "~1.0.0", "a", "^1.0.0")}},
		"b":      {"1.0.0": {Deps: d("shared", "^2.0.0"), Peers: d("host", "^1.0.0", "extra", "*")}},
		"shared": {"1.0.0": {}, "1.5.0": {}, "2.0.0": {}},
		"old":    {"1.0.0": {}, "1.0.7": {}, "1.1.0": {}},
		"host":   {"1.0.0": {}, "1.9.0": {}, "2.0.0": {}},
		"extra":  {"5.0.0": {}},
		"real":   {"3.0.0": {}, "4.0.0": {}},
		"forced": {"1.0.0": {}, "1.2.0": {}},
	}}
	files := map[string]string{
		"package.json": `{"name": "root", "private": true, "workspaces": ["packages/*"], "overrides": {"old": "1.0.0"},
			"dependencies": {"a": "^1.0.0", "host": "1.0.0", "alias": "npm:real@^3.0.0", "gone": "^1.0.0", "@corp/secret": "^1.0.0"}}`,
		"packages/x/package.json": `{"name": "x", "private": true, "dependencies": {"b": "^1.0.0", "y": "*"}}`,
		"packages/y/package.json": `{"name": "y", "private": true, "devDependencies": {"forced": "^1.0.0"}}`,
	}
	p, _, err := project.Load(t.Context(), testnet.Write(t, t.TempDir(), files))
	if err != nil {
		t.Fatal(err)
	}
	h := httpx.New(httpx.Options{Dir: t.TempDir(), Transport: w})
	if _, err := WorkOut(t.Context(), h, p, []string{"@corp/*"}); err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, pkg := range p.Packages("") {
		s := pkg.ID()
		if pkg.Dev {
			s += " dev"
		}
		got = append(got, s)
	}
	slices.Sort(got)
	want := []string{"a@1.0.0", "b@1.0.0", "extra@5.0.0", "forced@1.2.0 dev", "host@1.0.0", "old@1.0.0", "real@3.0.0", "shared@1.5.0", "shared@2.0.0"}
	if !slices.Equal(got, want) {
		t.Errorf("got  %v\nwant %v", got, want)
	}
	for _, m := range p.Manifests {
		if m.Lock == nil || m.Lock.Stand != inventory.WorkedOut {
			t.Errorf("%s: no worked-out versions", m.Path)
		}
	}
	if d := p.Manifests[0].Find("alias"); d.Package == nil || d.Package.ID() != "real@3.0.0" {
		t.Errorf("alias: %+v", d.Package)
	}
	for _, q := range w.Asked {
		if strings.Contains(q, "secret") || strings.HasSuffix(strings.TrimSpace(q), "/y") {
			t.Errorf("a private name went out: %s", q)
		}
	}

	// Without the network nothing may look as if it had been checked.
	p, _, _ = project.Load(t.Context(), testnet.Write(t, t.TempDir(), files))
	if _, err := WorkOut(t.Context(), httpx.New(httpx.Options{Dir: t.TempDir(), Offline: true}), p, nil); err == nil || p.Manifests[0].Lock != nil {
		t.Errorf("offline: error %v, lock %v", err, p.Manifests[0].Lock)
	}
}

// Several folders without a lock file are worked out at the same time: the
// answers for one don't wait for those of another. Each package is asked for
// once, and what its answer says about the newest version is passed on.
func TestWorkOutTogether(t *testing.T) {
	w := &testnet.World{NPM: map[string]map[string]testnet.Version{
		"a": {"1.0.0": {Deps: map[string]string{"c": "^1.0.0"}}}, "b": {"1.0.0": {Deps: map[string]string{"c": "^2.0.0"}}}, "c": {"1.0.0": {}, "2.0.0": {}, "2.5.0": {}},
	}}
	files := map[string]string{
		"x/package.json": `{"name": "x", "dependencies": {"a": "^1.0.0", "c": "^1.0.0"}}`,
		"y/package.json": `{"name": "y", "dependencies": {"b": "^1.0.0"}}`,
		"z/package.json": `{"name": "z", "dependencies": {"c": "^2.0.0"}}`,
	}
	p, _, err := project.Load(t.Context(), testnet.Write(t, t.TempDir(), files))
	if err != nil {
		t.Fatal(err)
	}
	newest, err := WorkOut(t.Context(), httpx.New(httpx.Options{Dir: t.TempDir(), Transport: w}), p, nil)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, l := range p.Locks {
		s := l.Path + ":"
		for _, pkg := range l.Packages {
			s += " " + pkg.ID()
		}
		got = append(got, s)
	}
	if want := []string{"x/package.json: a@1.0.0 c@1.0.0", "y/package.json: b@1.0.0 c@2.5.0", "z/package.json: c@2.5.0"}; !slices.Equal(got, want) {
		t.Errorf("got  %q\nwant %q", got, want)
	}
	if len(w.Asked) != 3 {
		t.Errorf("asked %q", w.Asked)
	}
	if newest["c"] != "2.5.0" || newest["a"] != "1.0.0" {
		t.Errorf("newest %v", newest)
	}
}
