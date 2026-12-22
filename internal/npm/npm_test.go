package npm

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/Aycan214/packgo/internal/inventory"
)

func load(t *testing.T, dir string) (*inventory.Manifest, *inventory.Lockfile) {
	t.Helper()
	data, err := os.ReadFile("testdata/demo/package.json")
	if err != nil {
		t.Fatal(err)
	}
	m := ParseManifest(data, "package.json", "")
	files, _ := filepath.Glob(filepath.Join("testdata/demo", dir, "*lock*"))
	if len(files) != 1 {
		t.Fatalf("%s: %v", dir, files)
	}
	lock, err := os.ReadFile(files[0])
	if err != nil {
		t.Fatal(err)
	}
	l := ParseLock(lock, filepath.Base(files[0]), []*inventory.Manifest{m})
	if l.Problem != "" {
		t.Fatalf("%s: %s", dir, l.Problem)
	}
	return m, l
}

// Every package manager locked the same package.json, so every reader must
// come to the same result.
func TestAllFormatsAgree(t *testing.T) {
	for _, dir := range []string{"npm1", "npm2", "npm3", "pnpm7", "pnpm8", "pnpm9", "yarn1", "berry", "bun"} {
		t.Run(dir, func(t *testing.T) {
			m, l := load(t, dir)
			ids := map[string]*inventory.Package{}
			for _, p := range l.Packages {
				ids[p.ID()] = p
				if p.Line == 0 || p.Source != inventory.FromRegistry || !DefaultRegistry(p.Resolved) {
					t.Errorf("%s: line %d source %s resolved %q", p.ID(), p.Line, p.Source, p.Resolved)
				}
				if !strings.HasPrefix(p.Integrity, "sha") && dir != "berry" {
					t.Errorf("%s has integrity %q", p.ID(), p.Integrity)
				}
			}
			for _, want := range []string{"debug@2.6.9", "debug@4.3.4", "ms@2.0.0", "ms@2.1.2", "react@18.2.0", "scheduler@0.23.2", "lodash.merge@4.6.2", "request@2.88.2", "tough-cookie@2.5.0", "esbuild@0.21.5", "@esbuild/linux-x64@0.21.5", "psl@1.15.0"} {
				if ids[want] == nil {
					t.Errorf("no %s", want)
				}
			}
			for name, want := range map[string]string{"old-debug": "debug@2.6.9", "debug": "debug@4.3.4", "react-dom": "react-dom@18.2.0", "fsevents": "fsevents@2.3.3", "request": "request@2.88.2"} {
				if p := m.Find(name).Package; p == nil || p.ID() != want {
					t.Errorf("%s is locked to %v, want %s", name, p, want)
				}
			}
			edge := func(from, name string) string {
				for _, e := range ids[from].Edges {
					if e.Name == name && e.To != nil {
						return e.To.ID()
					}
				}
				return ""
			}
			if a, b := edge("debug@2.6.9", "ms"), edge("debug@4.3.4", "ms"); a != "ms@2.0.0" || b != "ms@2.1.2" {
				t.Errorf("debug uses %q and %q", a, b)
			}
			if e := edge("request@2.88.2", "tough-cookie"); e != "tough-cookie@2.5.0" {
				t.Errorf("request uses %q", e)
			}
			for id, dev := range map[string]bool{"debug@4.3.4": true, "ms@2.1.2": true, "ms@2.0.0": false, "esbuild@0.21.5": true, "@esbuild/linux-x64@0.21.5": true, "psl@1.15.0": false, "js-tokens@4.0.0": false} {
				if p := ids[id]; p != nil && p.Dev != dev {
					t.Errorf("%s: dev = %v", id, p.Dev)
				}
			}
			if p := ids["fsevents@2.3.3"]; p != nil && !p.OptionalOnly {
				t.Error("fsevents is only optional")
			}
			for _, p := range l.Packages {
				for _, e := range p.Edges {
					if e.To == nil && !e.Optional {
						t.Errorf("%s needs %s %s, not found", p.ID(), e.Name, e.Range)
					}
				}
			}
		})
	}
	var first []string
	for _, dir := range []string{"npm3", "npm2", "npm1", "pnpm9", "pnpm8", "pnpm7", "berry", "bun", "yarn1"} {
		_, l := load(t, dir)
		var ids []string
		for _, p := range l.Packages {
			ids = append(ids, p.ID())
		}
		slices.Sort(ids)
		if first == nil {
			first = ids
			continue
		}
		for _, id := range first {
			if !slices.Contains(ids, id) {
				t.Errorf("%s misses %s", dir, id)
			}
		}
		for _, id := range ids {
			// Yarn Berry also locks node-gyp and what it needs, and both
			// Yarns keep a second extsprintf.
			if !slices.Contains(first, id) && dir != "berry" && id != "extsprintf@1.4.1" {
				t.Errorf("%s has %s more", dir, id)
			}
		}
	}
}

func TestClassify(t *testing.T) {
	for rng, want := range map[string]inventory.Source{
		"^1.0.0": inventory.FromRegistry, "latest": inventory.FromRegistry, "": inventory.FromRegistry, ">=1 <2": inventory.FromRegistry, "catalog:": inventory.FromRegistry,
		"workspace:*": inventory.FromProject, "file:../x": inventory.FromPath, "link:./y": inventory.FromPath, "../z": inventory.FromPath,
		"user/repo": inventory.FromGit, "user/repo#v1": inventory.FromGit, "github:user/repo": inventory.FromGit, "git+https://h/x.git": inventory.FromGit, "git@github.com:u/r.git": inventory.FromGit, "https://github.com/u/r": inventory.FromGit, "https://github.com/u/r.git#main": inventory.FromGit,
		"https://github.com/u/r/releases/download/v1/x.tgz": inventory.FromURL, "http://x.example/a.tgz": inventory.FromURL,
	} {
		if _, got := Classify("x", rng); got != want {
			t.Errorf("Classify(%q) = %s, want %s", rng, got, want)
		}
	}
	if real, _ := Classify("a", "npm:@s/b@^2"); real != "@s/b" {
		t.Errorf("alias = %q", real)
	}
	if real, _ := Classify("a", "npm:^2"); real != "a" {
		t.Errorf("npm:^2 is %q", real)
	}
}

func TestManifest(t *testing.T) {
	m := ParseManifest([]byte(`{
  "name": "lib", "version": "1.0.0", "main": "index.js",
  "scripts": {"test": "jest"},
  "dependencies": {"a": "1", "opt": "1"},
  "optionalDependencies": {"opt": "2"},
  "devDependencies": {"react": "18", "b": "1"},
  "peerDependencies": {"react": ">=17", "vue": "3"},
  "jest": {"preset": "ts-jest"}
}`), "package.json", "")
	if m.Problem != "" || !m.NPM.PublishesCode {
		t.Fatalf("%+v", m)
	}
	if d := m.Find("opt"); d.Group != inventory.Optional || d.Range != "2" || len(d.Also) != 0 {
		t.Errorf("opt = %+v", d)
	}
	if d := m.Find("react"); d.Group != inventory.Dev || !slices.Contains(d.Also, inventory.Peer) || d.Line != 6 {
		t.Errorf("react = %+v", d)
	}
	if len(m.NPM.Extra) == 0 || !slices.ContainsFunc(m.NPM.Extra, func(e inventory.Mention) bool { return e.Text == "ts-jest" && e.Under == "jest" }) {
		t.Errorf("extra = %+v", m.NPM.Extra)
	}
	if m := ParseManifest([]byte("{\n \"a\": 1,\n}"), "package.json", ""); !strings.Contains(m.Problem, "line 3") {
		t.Errorf("problem = %q", m.Problem)
	}
}

func TestBrokenLocks(t *testing.T) {
	for name, data := range map[string]string{
		"package-lock.json": "{\"lockfileVersion\": 3,\n<<<<<<< HEAD\n",
		"yarn.lock":         "\n<<<<<<< HEAD\nfoo@1:\n",
		"pnpm-lock.yaml":    "lockfileVersion: '9.0'\n\t- bad",
		"bun.lock":          "{",
		"bun.lockb":         "\x00\x01",
	} {
		l := ParseLock([]byte(data), name, nil)
		if l.Problem == "" || l.Fix == "" || len(l.Packages) != 0 {
			t.Errorf("%s: problem %q fix %q", name, l.Problem, l.Fix)
		}
	}
	for _, s := range []string{"foo", "foo@1:\n", "  version \"1\"\n", "# yarn lockfile v1\n\"a@1\":\n  resolved \"x\"\n"} {
		if l := ParseLock([]byte(s), "yarn.lock", nil); l.Problem == "" {
			t.Errorf("accepted yarn.lock %q", s)
		}
	}
	if l := ParseLock([]byte("# THIS IS AN AUTOGENERATED FILE.\n# yarn lockfile v1\n\n\n"), "yarn.lock", nil); l.Problem != "" {
		t.Errorf("an empty yarn.lock is fine: %s", l.Problem)
	}
}

// One entry that nobody has seen before doesn't hide the others.
func TestOddEntry(t *testing.T) {
	for name, c := range map[string]struct {
		file, data string
		odd        bool
	}{
		"pnpm, the project itself": {"pnpm-lock.yaml", "lockfileVersion: '6.0'\npackages:\n  /left@1.0.0:\n    resolution: {integrity: sha512-x}\n  'file:':\n    resolution: {directory: '', type: directory}\n    name: vue\n", false},
		"pnpm, Node.js":            {"pnpm-lock.yaml", "lockfileVersion: '9.0'\npackages:\n  node@runtime:26.15.1:\n    resolution: {type: variations}\n    version: 26.15.1\n    hasBin: true\n  left@1.0.0:\n    resolution: {integrity: sha512-x}\n", false},
		"pnpm, an address":         {"pnpm-lock.yaml", "lockfileVersion: '9.0'\npackages:\n  old@https://registry.npmjs.org/left/-/left-1.0.0.tgz:\n    resolution: {integrity: sha512-x, tarball: https://registry.npmjs.org/left/-/left-1.0.0.tgz}\n    version: 1.0.0\n", false},
		"pnpm":                     {"pnpm-lock.yaml", "lockfileVersion: '6.0'\npackages:\n  'new:thing':\n    resolution: {x: y}\n  /left@1.0.0:\n    resolution: {integrity: sha512-x}\n", true},
		"yarn":                     {"yarn.lock", "__metadata:\n  version: 8\n\n\"new@npm:1\":\n  version: 1.0.0\n\n\"left@npm:^1.0.0\":\n  version: 1.0.0\n  resolution: \"left@npm:1.0.0\"\n", true},
	} {
		l := ParseLock([]byte(c.data), c.file, nil)
		if len(l.Packages) != 1 || l.Packages[0].ID() != "left@1.0.0" || (l.Problem != "") != c.odd || (l.Fix != "") != c.odd {
			t.Errorf("%s: %d packages, problem %q", name, len(l.Packages), l.Problem)
		}
	}
}

func TestPnpmKeys(t *testing.T) {
	for key, want := range map[string]string{
		"/debug/2.6.9": "debug@2.6.9", "/@babel/core/7.0.0_react@17.0.0": "@babel/core@7.0.0", "/debug@4.3.4(supports-color@8)": "debug@4.3.4",
		"@s/a@1.0.0(b@2)(c@3)": "@s/a@1.0.0", "lodash._root@3.0.1": "lodash._root@3.0.1", "/lodash._root/3.0.1": "lodash._root@3.0.1", "1.0.0_react@17": "1.0.0",
	} {
		if got := normalizeKey(key); got != want {
			t.Errorf("normalizeKey(%q) = %q, want %q", key, got, want)
		}
	}
}
