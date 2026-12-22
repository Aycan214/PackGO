package project

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
)

// File is one file of the project.
type File struct {
	Path string // relative to the root, with slashes
	Size int64
}

// Tree is the list of files that belong to the project: what Git ignores,
// installed packages and build caches are left out.
type Tree struct {
	Root  string
	Files []File
	set   map[string]int
	// Outside are links to code outside of Root, Closed the folders that
	// can't be opened. Neither was read.
	Outside, Closed []string
}

// MaxFile is the size above which a source file is not read. Files that big
// are bundles or data.
const MaxFile = 2 << 20

const maxFiles = 300_000

// skipDirs never hold a project's own source.
var skipDirs = map[string]bool{
	"node_modules": true, ".git": true, ".hg": true, ".svn": true, "bower_components": true, "jspm_packages": true,
	".yarn": true, ".pnpm-store": true, ".next": true, ".nuxt": true, ".output": true, ".svelte-kit": true, ".turbo": true,
	".cache": true, ".parcel-cache": true, ".vercel": true, ".netlify": true, ".nyc_output": true, ".angular": true,
	".packgo-backup": true, "packgo-reports": true, ".venv": true, "venv": true, "__pycache__": true, ".gradle": true,
}

// Walk lists the files under root. It does not follow symbolic links, so a
// hostile project can't lead it out of the folder.
func Walk(ctx context.Context, root string) (*Tree, error) {
	t := &Tree{Root: root, set: map[string]int{}}
	var walk func(rel string, rules []ignoreRule) error
	walk = func(rel string, rules []ignoreRule) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		entries, err := os.ReadDir(filepath.Join(root, filepath.FromSlash(rel)))
		if err != nil {
			if rel == "" {
				return err
			}
			t.Closed = append(t.Closed, rel)
			return nil
		}
		join := func(name string) string {
			if rel == "" {
				return name
			}
			return rel + "/" + name
		}
		if slices.ContainsFunc(entries, func(e fs.DirEntry) bool { return e.Name() == ".gitignore" && e.Type().IsRegular() }) {
			if data, err := t.Read(join(".gitignore")); err == nil {
				rules = append(slices.Clip(rules), parseIgnore(string(data), rel)...)
			}
		}
		vendored := slices.ContainsFunc(entries, func(e fs.DirEntry) bool { return e.Name() == "go.mod" })
		for _, e := range entries {
			name, path := e.Name(), join(e.Name())
			switch {
			case e.IsDir():
				if skipDirs[name] || (vendored && name == "vendor") || ignored(rules, path, true) {
					continue
				}
				if err := walk(path, rules); err != nil {
					return err
				}
			case e.Type()&fs.ModeSymlink != 0:
				if !skipDirs[name] && !ignored(rules, path, true) && t.leadsOut(path) {
					t.Outside = append(t.Outside, path)
				}
			case e.Type().IsRegular():
				// A lock file counts even if Git ignores it: it decides what
				// this folder installs.
				if ignored(rules, path, false) && !isLock(name) {
					continue
				}
				info, err := e.Info()
				if err != nil {
					continue
				}
				if len(t.Files) >= maxFiles {
					return fmt.Errorf("the folder has more than %d files; run packgo on a smaller folder", maxFiles)
				}
				t.set[path] = len(t.Files)
				t.Files = append(t.Files, File{Path: path, Size: info.Size()})
			}
		}
		return nil
	}
	if err := walk("", nil); err != nil {
		return nil, err
	}
	return t, nil
}

// leadsOut reports whether a link leads to a folder or a source file outside
// of the project.
func (t *Tree) leadsOut(rel string) bool {
	root, err := filepath.EvalSymlinks(t.Root)
	if err != nil {
		return false
	}
	target, err := filepath.EvalSymlinks(filepath.Join(root, filepath.FromSlash(rel)))
	if err != nil {
		return false // it leads nowhere
	}
	if in, err := filepath.Rel(root, target); err == nil && filepath.IsLocal(in) {
		return false
	}
	info, err := os.Stat(target)
	return err == nil && (info.IsDir() || codeExt.MatchString(target))
}

var codeExt = regexp.MustCompile(`(?i)\.([cm]?[jt]sx?|vue|svelte|astro|go)$`)

func isLock(name string) bool {
	switch name {
	case "package-lock.json", "npm-shrinkwrap.json", "yarn.lock", "pnpm-lock.yaml", "bun.lock", "bun.lockb", "go.sum":
		return true
	}
	return false
}

// Has reports whether the project has a file.
func (t *Tree) Has(rel string) bool { _, ok := t.set[rel]; return ok }

// maxManifest limits lock files; the largest known ones have about 30 MB.
const maxManifest = 64 << 20

// Read returns the content of a file, given by its path relative to the root.
func (t *Tree) Read(rel string) ([]byte, error) {
	full := filepath.Join(t.Root, filepath.FromSlash(rel))
	if !filepath.IsLocal(filepath.FromSlash(rel)) {
		return nil, fmt.Errorf("%s is outside of the project", rel)
	}
	info, err := os.Lstat(full)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("%s is not a regular file", rel)
	}
	if info.Size() > maxManifest {
		return nil, fmt.Errorf("%s has %d MB, more than packgo reads", rel, info.Size()>>20)
	}
	return os.ReadFile(full)
}

// Source reads a source file, or returns nil if it is too large.
func (t *Tree) Source(f File) ([]byte, error) {
	if f.Size > MaxFile {
		return nil, nil
	}
	data, err := t.Read(f.Path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	return data, err
}

// Under returns the files below a folder ("" for all of them).
func (t *Tree) Under(dir string) []File {
	if dir == "" {
		return t.Files
	}
	var out []File
	for _, f := range t.Files {
		if strings.HasPrefix(f.Path, dir+"/") {
			out = append(out, f)
		}
	}
	return out
}
