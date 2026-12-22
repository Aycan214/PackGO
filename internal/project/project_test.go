package project

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/Aycan214/packgo/internal/inventory"
)

func load(t *testing.T, files map[string]string) (*inventory.Project, *Tree) {
	t.Helper()
	dir := t.TempDir()
	for name, text := range files {
		full := filepath.Join(dir, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(text), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	p, tree, err := Load(t.Context(), dir)
	if err != nil {
		t.Fatal(err)
	}
	return p, tree
}

func manifest(t *testing.T, p *inventory.Project, path string) *inventory.Manifest {
	t.Helper()
	for _, m := range p.Manifests {
		if m.Path == path {
			return m
		}
	}
	t.Fatalf("no manifest %s", path)
	return nil
}

func paths(p *inventory.Project) string {
	var out []string
	for _, m := range p.Manifests {
		out = append(out, m.Path)
	}
	return strings.Join(out, " ")
}

func TestWalk(t *testing.T) {
	_, tree := load(t, map[string]string{
		".gitignore":              "/build\n*.log\n!keep.log\nout/\ndocs/*.html\npackage-lock.json\n",
		"package.json":            "{}",
		"package-lock.json":       "{}", // counts although Git ignores it
		"build/a.js":              "",
		"src/build/a.js":          "", // the rule names only the folder at the top
		"x.log":                   "",
		"src/keep.log":            "",
		"src/out/a.js":            "",
		"src/out.js":              "",
		"docs/a.html":             "",
		"docs/sub/a.html":         "",
		"node_modules/x/index.js": "",
		"src/.gitignore":          "/own.js\n",
		"src/own.js":              "",
		"src/deep/own.js":         "",
		"tool/go.mod":             "module x\n",
		"tool/vendor/y/y.go":      "",
		"vendor/z.js":             "", // only Go keeps packages there
	})
	var got []string
	for _, f := range tree.Files {
		got = append(got, f.Path)
	}
	slices.Sort(got)
	want := []string{".gitignore", "docs/sub/a.html", "package-lock.json", "package.json", "src/.gitignore", "src/build/a.js", "src/deep/own.js", "src/keep.log", "src/out.js", "tool/go.mod", "vendor/z.js"}
	if !slices.Equal(got, want) {
		t.Errorf("got  %q\nwant %q", got, want)
	}
}

// Links could lead out of the project.
func TestLinksAreNotFollowed(t *testing.T) {
	outside := t.TempDir()
	if err := os.WriteFile(filepath.Join(outside, "package.json"), []byte(`{"dependencies": {"secret": "1"}}`), 0o644); err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	if err := os.Symlink(outside, filepath.Join(dir, "sub")); err != nil {
		t.Skip("this computer doesn't allow symbolic links")
	}
	if err := os.Symlink(filepath.Join(outside, "package.json"), filepath.Join(dir, "package.json")); err != nil {
		t.Fatal(err)
	}
	p, tree, err := Load(t.Context(), dir)
	if err != nil || len(p.Manifests) != 0 || len(tree.Files) != 0 {
		t.Errorf("%v %v %v", paths(p), tree.Files, err)
	}
}

func TestReadStaysInside(t *testing.T) {
	_, tree := load(t, map[string]string{"package.json": "{}"})
	for _, name := range []string{"../x", "/etc/passwd", "a/../../x"} {
		if _, err := tree.Read(name); err == nil {
			t.Errorf("%s was read", name)
		}
	}
}

func TestTarget(t *testing.T) {
	dir := t.TempDir()
	for name, text := range map[string]string{"package.json": `{"dependencies": {"a": "1"}}`, "readme.txt": ""} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(text), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	for target, ok := range map[string]bool{"package.json": true, ".": true, "readme.txt": false, "missing": false} {
		if p, _, err := Load(t.Context(), filepath.Join(dir, target)); (err == nil) != ok || (ok && paths(p) != "package.json") {
			t.Errorf("%s: %v", target, err)
		}
	}
}

func TestWorkspaces(t *testing.T) {
	p, _ := load(t, map[string]string{
		"package.json":                     `{"name": "root", "workspaces": ["packages/*", "apps/**", "!packages/old", "examples/{one,two}"]}`,
		"package-lock.json":                `{"lockfileVersion": 3, "packages": {"": {}, "packages/a": {"dependencies": {"x": "^2.0.0"}}, "apps/web/site": {"dependencies": {"x": "^1.0.0"}}, "examples/one": {"dependencies": {"x": "^1.0.0"}}, "node_modules/x": {"version": "1.0.0"}, "packages/a/node_modules/x": {"version": "2.0.0"}}}`,
		"packages/a/package.json":          `{"name": "a", "dependencies": {"x": "^2.0.0"}}`,
		"packages/old/package.json":        `{"name": "old", "dependencies": {"x": "^1.0.0"}}`,
		"apps/web/site/package.json":       `{"name": "site", "dependencies": {"x": "^1.0.0"}}`,
		"examples/one/package.json":        `{"name": "one", "dependencies": {"x": "^1.0.0"}}`,
		"examples/other/package.json":      `{"name": "other", "dependencies": {"x": "^1.0.0"}}`,
		"packages/a/fixtures/package.json": `{"name": "data", "dependencies": {"x": "^1.0.0"}}`,
		"packages/a/esm/package.json":      `{"type": "module"}`,
	})
	if got := paths(p); got != "package.json examples/one/package.json packages/a/package.json packages/old/package.json apps/web/site/package.json" {
		t.Errorf("manifests: %s", got)
	}
	slices.Sort(p.Skipped)
	if !slices.Equal(p.Skipped, []string{"examples/other/package.json", "packages/a/fixtures/package.json"}) {
		t.Errorf("skipped: %q", p.Skipped)
	}
	root := manifest(t, p, "package.json")
	for name, version := range map[string]string{"packages/a/package.json": "2.0.0", "apps/web/site/package.json": "1.0.0", "examples/one/package.json": "1.0.0"} {
		m := manifest(t, p, name)
		if m.Parent != root || m.Lock != root.Lock || m.Deps[0].Package == nil || m.Deps[0].Package.Version != version {
			t.Errorf("%s: parent %v, dependency %+v", name, m.Parent, m.Deps[0].Package)
		}
	}
	// Outside of the workspace it has no lock file.
	if old := manifest(t, p, "packages/old/package.json"); old.Lock != nil || old.Parent != nil {
		t.Errorf("%+v", old)
	}
}

func TestLockFileInFolder(t *testing.T) {
	p, _ := load(t, map[string]string{
		"web/package.json":          `{"workspaces": ["libs/*"], "packageManager": "yarn@1.22.0"}`,
		"web/package-lock.json":     `{}`,
		"web/yarn.lock":             "# yarn lockfile v1\n\n\nx@^1.0.0:\n  version \"1.1.0\"\n",
		"web/libs/one/package.json": `{"dependencies": {"x": "^1.0.0"}}`,
		"broken/package.json":       `{"dependencies": {"x": "^1.0.0"}}`,
		"broken/package-lock.json":  "{\n<<<<<<< HEAD\n",
		"pnpm/pnpm-workspace.yaml":  "packages: [one]\ncatalog:\n  x: ^1.0.0\ncatalogs:\n  old:\n    z: ^0.9.0\n",
		"pnpm/one/package.json":     `{"dependencies": {"x": "catalog:"}, "devDependencies": {"y": "catalog:none"}, "optionalDependencies": {"z": "catalog:old"}}`,
		"pnpm/pnpm-lock.yaml":       "lockfileVersion: '9.0'\nimporters:\n  one:\n    dependencies:\n      x:\n        specifier: 'catalog:'\n        version: 1.4.0\npackages:\n  x@1.4.0:\n    resolution: {integrity: sha512-x}\n",
	})
	root := manifest(t, p, "web/package.json")
	if root.Lock.Kind != "yarn.lock" || root.Lock.Path != "web/yarn.lock" || !slices.Equal(root.OtherLocks, []string{"package-lock.json"}) {
		t.Errorf("%+v, others %q", root.Lock, root.OtherLocks)
	}
	if d := manifest(t, p, "web/libs/one/package.json").Deps[0]; d.Package == nil || d.Package.Version != "1.1.0" {
		t.Errorf("%+v", d)
	}
	if l := manifest(t, p, "broken/package.json").Lock; l.Problem == "" || l.Fix == "" {
		t.Errorf("%+v", l)
	}
	one := manifest(t, p, "pnpm/one/package.json")
	if d := one.Deps[0]; d.Range != "^1.0.0" || d.Package == nil || d.Package.Version != "1.4.0" {
		t.Errorf("%+v %+v", d, d.Package)
	}
	for _, d := range one.Deps {
		if want := map[string]string{"y": "catalog:none", "z": "^0.9.0"}[d.Name]; want != "" && d.Range != want {
			t.Errorf("%+v, want %s", d, want)
		}
	}
}

func TestSettings(t *testing.T) {
	p, _ := load(t, map[string]string{
		"a/package.json":        `{"dependencies": {"x": "1"}}`,
		"a/.npmrc":              "; comment\nregistry = \"https://npm.example.com/\"\n@corp:registry=https://corp.example.com\nmin-release-age=3\n//npm.example.com/:_authToken=secret\n",
		"b/package.json":        `{"dependencies": {"x": "1"}}`,
		"b/pnpm-workspace.yaml": "minimumReleaseAge: 1440\nonlyBuiltDependencies: [esbuild]\nallowBuilds:\n  sharp: true\n  core-js: false\n",
		"c/package.json":        `{"dependencies": {"x": "1"}}`,
		"c/.yarnrc.yml":         "npmRegistryServer: https://y.example.com\nnpmMinimalAgeGate: 3d\nnpmScopes:\n  corp:\n    npmRegistryServer: https://corp.example.com\n",
		"d/package.json":        `{"dependencies": {"x": "1"}}`,
		"d/bunfig.toml":         "[install]\nminimumReleaseAge = 259200\n",
		"e/package.json":        `{"dependencies": {"x": "1"}}`,
		"e/.npmrc":              "min-release-age=0\n",
	})
	a, b, c := manifest(t, p, "a/package.json").Settings, manifest(t, p, "b/package.json").Settings, manifest(t, p, "c/package.json").Settings
	if a.Registry != "https://npm.example.com/" || a.Scopes["@corp"] != "https://corp.example.com" || a.Cooldown != "a/.npmrc" {
		t.Errorf("npm: %+v", a)
	}
	if !b.AllowsScripts["esbuild"] || !b.AllowsScripts["sharp"] || b.AllowsScripts["core-js"] || b.Cooldown != "b/pnpm-workspace.yaml" {
		t.Errorf("pnpm: %+v", b)
	}
	if c.Registry != "https://y.example.com" || c.Scopes["@corp"] != "https://corp.example.com" || c.Cooldown != "c/.yarnrc.yml" {
		t.Errorf("yarn: %+v", c)
	}
	if s := manifest(t, p, "d/package.json").Settings; s.Cooldown != "d/bunfig.toml" {
		t.Errorf("bun: %+v", s)
	}
	if s := manifest(t, p, "e/package.json").Settings; s.Cooldown != "" {
		t.Errorf("switched off: %+v", s)
	}
}

func TestGo(t *testing.T) {
	p, _ := load(t, map[string]string{
		"go.mod":                      "module example.com/a\n\nrequire example.com/x v1.0.0\n",
		"go.sum":                      "example.com/x v1.0.0 h1:x=\n",
		"go.work":                     "go 1.26\n\nuse (\n\t.\n\t./sub\n)\n",
		"sub/go.mod":                  "module example.com/a/sub\n\nrequire example.com/y v1.0.0\n",
		"broken/go.mod":               "module\n",
		"testdata/go.mod":             "module data\n",
		"examples/one/go.mod":         "module one\n",
		"vendored/go.mod":             "module v\n",
		"vendored/vendor/modules.txt": "",
	})
	if got := paths(p); got != "broken/go.mod go.mod sub/go.mod vendored/go.mod" {
		t.Errorf("manifests: %s", got)
	}
	if !slices.Equal(p.Work, []string{"example.com/a", "example.com/a/sub"}) {
		t.Errorf("workspace: %q", p.Work)
	}
	if !manifest(t, p, "vendored/go.mod").Go.Vendored || manifest(t, p, "go.mod").Go.Vendored {
		t.Error("vendored")
	}
	if manifest(t, p, "broken/go.mod").Problem == "" {
		t.Error("a broken go.mod must be reported")
	}
	// Without go.sum the versions are still known.
	sub := manifest(t, p, "sub/go.mod")
	if sub.Lock != nil || sub.Deps[0].Package == nil || len(p.Locks) != 2 {
		t.Errorf("%+v, %d lock files", sub.Deps[0], len(p.Locks))
	}
}

func TestWhatGitIgnores(t *testing.T) {
	dir := t.TempDir()
	for name, text := range map[string]string{
		".gitignore": "/gen/**/*.ts\n*.pb.go\ncache/\n!keep.pb.go\n", "a/.gitignore": "x.js\n",
		"gen/a/b.ts": "", "x.pb.go": "package x", "cache/deep/c.js": "", "cache/dist/d.js": "", "cache/e.txt": "", "a/x.js": "", "x.js": "",
	} {
		p := filepath.Join(dir, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(text), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	tree, err := Walk(t.Context(), dir)
	if err != nil {
		t.Fatal(err)
	}
	var hidden []string
	for _, f := range tree.Hidden {
		hidden = append(hidden, f.Path)
	}
	slices.Sort(hidden)
	if want := []string{"a/x.js", "cache/deep/c.js", "gen/a/b.ts"}; !slices.Equal(hidden, want) {
		t.Errorf("hidden: %v, want %v", hidden, want)
	}
	if !tree.Has("x.pb.go") || !tree.Has("x.js") || tree.Has("a/x.js") {
		t.Errorf("files: %v", tree.Files)
	}
	for file, want := range map[string]bool{"gen/new/z.ts": true, "gen/z.js": false, "cache/z": true, "a/x.js": true, "a/b/x.js": true, "b/x.js": false, "z.pb.go": true, "keep.pb.go": false} {
		if got := tree.Ignores(file); got != want {
			t.Errorf("Ignores(%s) = %v", file, got)
		}
	}
}
