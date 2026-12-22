package fixer

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path"
	"slices"
	"strings"
	"time"
)

// Folder holds the copies, inside the project.
const Folder = ".packgo-backup"

// ErrNothing: there is no fix to take back.
var ErrNothing = errors.New("there is no fix to take back")

// ErrChanged: somebody has worked on a file since the fix.
type ErrChanged struct{ Path string }

func (e *ErrChanged) Error() string {
	return e.Path + " has changed since the fix, so taking it back would lose that work"
}

type record struct {
	Time  time.Time    `json:"time"`
	Files []recordFile `json:"files"`
}

type recordFile struct {
	Path string `json:"path"`
	// After is the checksum of what PackGO wrote.
	After string `json:"after"`
}

func sum(data []byte) string {
	h := sha256.Sum256(data)
	return hex.EncodeToString(h[:])
}

// Write saves the edits. Copies of the files come first, and if anything goes
// wrong they are put back. os.Root keeps every path, links included, inside
// the project.
func Write(dir string, edits []Edit, now time.Time) error {
	root, err := os.OpenRoot(dir)
	if err != nil {
		return err
	}
	defer root.Close()
	rec := record{Time: now.UTC()}
	id := path.Join(Folder, now.UTC().Format("20060102-150405.000"))
	if err := root.MkdirAll(id, 0o755); err != nil {
		return err
	}
	// Copies of package.json are nothing for the repository.
	if err := root.WriteFile(path.Join(Folder, ".gitignore"), []byte("*\n"), 0o644); err != nil {
		return err
	}
	for _, e := range edits {
		data, err := root.ReadFile(e.Path)
		if err != nil {
			return err
		}
		if !bytes.Equal(data, e.Before) {
			return fmt.Errorf("%s changed while PackGO was reading the project; run it again", e.Path)
		}
		if err := write(root, path.Join(id, "files", e.Path), e.Before); err != nil {
			return err
		}
		rec.Files = append(rec.Files, recordFile{e.Path, sum(e.After)})
	}
	data, _ := json.MarshalIndent(rec, "", "  ")
	if err := write(root, path.Join(id, "backup.json"), data); err != nil {
		return err
	}
	for i, e := range edits {
		if err := write(root, e.Path, e.After); err != nil {
			for _, d := range edits[:i] {
				err = errors.Join(err, write(root, d.Path, d.Before))
			}
			return err
		}
	}
	return nil
}

// write replaces a file in one step, so that nobody ever sees half of it.
func write(root *os.Root, name string, data []byte) error {
	mode := fs.FileMode(0o644)
	if info, err := root.Lstat(name); err == nil {
		if !info.Mode().IsRegular() {
			return fmt.Errorf("%s is not a normal file", name)
		}
		mode = info.Mode().Perm()
	}
	if err := root.MkdirAll(path.Dir(name), 0o755); err != nil {
		return err
	}
	tmp := name + ".packgo-tmp"
	if err := root.WriteFile(tmp, data, mode); err != nil {
		return err
	}
	if err := root.Rename(tmp, name); err != nil {
		return errors.Join(err, root.Remove(tmp))
	}
	return nil
}

// Undo takes the last fix back and returns the files it restored.
func Undo(dir string) ([]string, error) {
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	entries, err := fs.ReadDir(root.FS(), Folder)
	if err != nil {
		return nil, ErrNothing
	}
	var ids []string
	for _, e := range entries {
		if e.IsDir() {
			ids = append(ids, e.Name())
		}
	}
	slices.Sort(ids)
	for _, id := range slices.Backward(ids) {
		at := path.Join(Folder, id)
		data, err := root.ReadFile(path.Join(at, "backup.json"))
		if err != nil {
			continue // that fix never got as far as changing anything
		}
		var rec record
		if err := json.Unmarshal(data, &rec); err != nil {
			return nil, fmt.Errorf("%s: %w", at, err)
		}
		var before [][]byte
		for _, f := range rec.Files {
			if !fs.ValidPath(f.Path) || strings.HasPrefix(f.Path, Folder) {
				return nil, fmt.Errorf("%s names %q, which is no file of the project", at, f.Path)
			}
			now, err := root.ReadFile(f.Path)
			if err != nil {
				return nil, err
			}
			if sum(now) != f.After {
				return nil, &ErrChanged{f.Path}
			}
			old, err := root.ReadFile(path.Join(at, "files", f.Path))
			if err != nil {
				return nil, err
			}
			before = append(before, old)
		}
		var done []string
		for i, f := range rec.Files {
			if err := write(root, f.Path, before[i]); err != nil {
				return done, err
			}
			done = append(done, f.Path)
		}
		return done, root.RemoveAll(at)
	}
	return nil, ErrNothing
}
