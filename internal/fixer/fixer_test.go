package fixer

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Aycan214/packgo/internal/audit"
	"github.com/Aycan214/packgo/internal/inventory"
	"github.com/Aycan214/packgo/internal/testnet"
)

var now = time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)

func world() *testnet.World {
	return &testnet.World{NPM: map[string]map[string]testnet.Version{
		"idle":   {"1.0.0": {Deps: map[string]string{"shared": "^1.0.0", "lonely": "^1.0.0"}}},
		"lonely": {"1.0.0": {Deps: map[string]string{"idle": "*"}}}, // a circle
		"shared": {"1.0.0": {}},
		"busy":   {"1.0.0": {Deps: map[string]string{"shared": "^1.0.0"}}},
		"tool":   {"1.0.0": {Deps: map[string]string{"shared": "^1.0.0"}}},
	}, Go: map[string]map[string]testnet.GoVersion{"example.com/a": {"v1.0.0": {}}, "example.com/b": {"v1.0.0": {}}}}
}

func build(t *testing.T, w *testnet.World, dir string) *Set {
	t.Helper()
	res, err := audit.Run(t.Context(), audit.Options{Target: dir, Now: now, Client: w.Client(t)})
	if err != nil {
		t.Fatal(err)
	}
	set, err := Build(res, func(m *inventory.Manifest) string { return "relock " + m.Path })
	if err != nil {
		t.Fatal(err)
	}
	return set
}

func read(t *testing.T, dir, name string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(dir, filepath.FromSlash(name)))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func save(t *testing.T, dir string, set *Set) {
	t.Helper()
	if err := Write(dir, set.Edits, now); err != nil {
		t.Fatal(err)
	}
}

// What is left is what npm would write: the packages that nothing else needs
// are gone, and the mark "dev" is right for the others.
func TestRemove(t *testing.T) {
	w := world()
	before := "{\n\t\"name\": \"app\",\r\n\t\"dependencies\": {\r\n\t\t\"busy\": \"^1.0.0\",\r\n\t\t\"idle\": \"^1.0.0\"\r\n\t},\r\n\t\"license\": \"MIT\"\r\n}\r\n"
	lock := w.Lock(before, "busy@1.0.0", "idle@1.0.0", "lonely@1.0.0", "shared@1.0.0")
	dir := testnet.Write(t, t.TempDir(), map[string]string{"package.json": before, "package-lock.json": lock, "src/a.js": "import 'busy'"})
	set := build(t, w, dir)
	if len(set.Changes) != 1 || set.Changes[0].Leaves != 2 || len(set.Relock) != 0 {
		t.Fatalf("%+v", set)
	}
	save(t, dir, set)
	after := "{\n\t\"name\": \"app\",\r\n\t\"dependencies\": {\r\n\t\t\"busy\": \"^1.0.0\"\r\n\t},\r\n\t\"license\": \"MIT\"\r\n}\r\n"
	if got := read(t, dir, "package.json"); got != after {
		t.Errorf("package.json: %q", got)
	}
	if got, want := read(t, dir, "package-lock.json"), w.Lock(after, "busy@1.0.0", "shared@1.0.0"); got != want {
		t.Errorf("package-lock.json:\n%s\nwant\n%s", got, want)
	}
	files, err := Undo(dir)
	if err != nil || len(files) != 2 || read(t, dir, "package.json") != before || read(t, dir, "package-lock.json") != lock {
		t.Errorf("undo: %v %v", files, err)
	}
	if _, err := Undo(dir); !errors.Is(err, ErrNothing) {
		t.Errorf("second undo: %v", err)
	}
}

// Only a tool needs the shared package from now on.
func TestRemoveLeavesDevelopmentPackage(t *testing.T) {
	w := world()
	pkg := func(deps string) string {
		return `{"name": "app",` + deps + ` "scripts": {"x": "tool"}, "devDependencies": {"tool": "^1.0.0"}}`
	}
	dir := testnet.Write(t, t.TempDir(), map[string]string{"package.json": pkg(` "dependencies": {"idle": "^1.0.0"},`), "src/a.js": "",
		"package-lock.json": w.Lock(pkg(` "dependencies": {"idle": "^1.0.0"},`), "idle@1.0.0", "lonely@1.0.0", "shared@1.0.0", "tool@1.0.0 dev")})
	save(t, dir, build(t, w, dir))
	if got, want := read(t, dir, "package.json"), pkg(""); got != want {
		t.Errorf("package.json: %s\nwant %s", got, want)
	}
	lock := read(t, dir, "package-lock.json")
	i := strings.Index(lock, `"node_modules/shared"`)
	if i < 0 || !strings.Contains(lock[i:], `"dev": true`) || strings.Contains(lock, "lonely") {
		t.Errorf("shared is for development only now:\n%s", lock)
	}
}

func TestMove(t *testing.T) {
	w := world()
	pkg := func(deps string) string {
		return "{\n  \"name\": \"app\",\n  \"scripts\": {\n    \"start\": \"node a.js\",\n    \"x\": \"tool\"\n  },\n  " + deps + "\n}\n"
	}
	before := pkg("\"devDependencies\": {\n    \"busy\": \"^1.0.0\",\n    \"tool\": \"^1.0.0\"\n  }")
	dir := testnet.Write(t, t.TempDir(), map[string]string{"package.json": before, "a.js": "require('busy')", "package-lock.json": w.Lock(before, "busy@1.0.0 dev", "shared@1.0.0 dev", "tool@1.0.0 dev")})
	save(t, dir, build(t, w, dir))
	if got, want := read(t, dir, "package.json"), pkg("\"dependencies\": {\n    \"busy\": \"^1.0.0\"\n  },\n  \"devDependencies\": {\n    \"tool\": \"^1.0.0\"\n  }"); got != want {
		t.Errorf("package.json: %s\nwant %s", got, want)
	}
	if lock := read(t, dir, "package-lock.json"); strings.Count(lock, `"dev": true`) != 1 {
		t.Errorf("only tool is for development:\n%s", lock)
	}
}

func TestWorkspaceMember(t *testing.T) {
	w := world()
	root := `{"name": "app", "private": true, "workspaces": ["packages/*"]}`
	member := `{"name": "one", "version": "1.0.0", "dependencies": {"busy": "^1.0.0", "idle": "^1.0.0"}}`
	lock := w.Lock(root, "busy@1.0.0", "idle@1.0.0", "lonely@1.0.0", "shared@1.0.0")
	lock = strings.Replace(lock, `"packages": {`, `"packages": {"packages/one": `+member+`, "node_modules/one": {"resolved": "packages/one", "link": true},`, 1)
	dir := testnet.Write(t, t.TempDir(), map[string]string{"package.json": root, "packages/one/package.json": member, "packages/one/a.js": "import 'busy'", "package-lock.json": lock})
	save(t, dir, build(t, w, dir))
	if got := read(t, dir, "packages/one/package.json"); strings.Contains(got, "idle") || !strings.Contains(got, "busy") {
		t.Error(got)
	}
	got := read(t, dir, "package-lock.json")
	if strings.Contains(got, "idle") || strings.Contains(got, "lonely") || !strings.Contains(got, `"node_modules/busy"`) || !strings.Contains(got, `"node_modules/one"`) {
		t.Error(got)
	}
}

func TestOtherLockFilesNeedTheirTool(t *testing.T) {
	w := world()
	dir := testnet.Write(t, t.TempDir(), map[string]string{"package.json": `{"name": "app", "dependencies": {"idle": "^1.0.0"}}`, "a.js": "",
		"yarn.lock": "# yarn lockfile v1\n\n\nidle@^1.0.0:\n  version \"1.0.0\"\n  resolved \"https://registry.yarnpkg.com/idle/-/idle-1.0.0.tgz#x\"\n"})
	if set := build(t, w, dir); len(set.Edits) != 1 || len(set.Relock) != 1 {
		t.Errorf("%+v", set)
	}
}

func TestGoMod(t *testing.T) {
	w := world()
	dir := testnet.Write(t, t.TempDir(), map[string]string{
		"go.mod": "module example.com/app\n\ngo 1.26.0\n\nrequire (\n\texample.com/a v1.0.0\n\texample.com/b v1.0.0 // keep in step with the server\n)\n",
		"go.sum": "example.com/a v1.0.0 h1:a=\n", "main.go": "package main\n\nimport _ \"example.com/b\"\n"})
	save(t, dir, build(t, w, dir))
	if got := read(t, dir, "go.mod"); got != "module example.com/app\n\ngo 1.26.0\n\nrequire example.com/b v1.0.0 // keep in step with the server\n" {
		t.Errorf("%s", got)
	}
}

// Work that was done after the fix is not thrown away, and a prepared backup
// can't reach files outside the project.
func TestUndoIsCareful(t *testing.T) {
	w := world()
	pkg := `{"name": "app", "dependencies": {"idle": "^1.0.0"}}`
	dir := testnet.Write(t, t.TempDir(), map[string]string{"package.json": pkg, "a.js": "", "package-lock.json": w.Lock(pkg, "idle@1.0.0", "shared@1.0.0", "lonely@1.0.0")})
	save(t, dir, build(t, w, dir))
	testnet.Write(t, dir, map[string]string{"package.json": `{"name": "app", "version": "2.0.0"}`})
	var changed *ErrChanged
	if _, err := Undo(dir); !errors.As(err, &changed) || changed.Path != "package.json" {
		t.Errorf("undo over later work: %v", err)
	}
	if !strings.Contains(read(t, dir, "package.json"), "2.0.0") {
		t.Error("the later work is gone")
	}
	for _, name := range []string{"../x", "/etc/passwd", ".packgo-backup/y", `C:\x`} {
		bad := testnet.Write(t, t.TempDir(), map[string]string{".packgo-backup/1/backup.json": `{"files": [{"path": "` + strings.ReplaceAll(name, `\`, `\\`) + `", "after": ""}]}`})
		if files, err := Undo(bad); err == nil {
			t.Errorf("%s: restored %v", name, files)
		}
	}
}
