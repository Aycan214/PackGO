package usage

import (
	"context"
	"path"
	"runtime"
	"strings"
	"sync"

	"github.com/Aycan214/packgo/internal/project"
)

// each runs f for every index with a few workers. The error is the context's.
func each(ctx context.Context, n int, f func(i int)) error {
	var wg sync.WaitGroup
	next := make(chan int)
	for range min(runtime.GOMAXPROCS(0), 8, n) {
		wg.Go(func() {
			for i := range next {
				f(i)
			}
		})
	}
	for i := range n {
		if ctx.Err() != nil {
			break
		}
		next <- i
	}
	close(next)
	wg.Wait()
	return ctx.Err()
}

// maxKept limits how much of the project's text stays in memory.
const maxKept = 128 << 20

// read returns the content of a file, which several passes want. Nobody may
// change it.
func (a *analysis) read(file string) ([]byte, error) {
	if data, ok := a.texts.Load(file); ok {
		return data.([]byte), nil
	}
	data, err := a.t.Read(file)
	if err == nil && a.kept.Add(int64(len(data))) <= maxKept {
		a.texts.Store(file, data)
	}
	return data, err
}

// source is read for the source files that Tree.Source gives.
func (a *analysis) source(f project.File) ([]byte, error) {
	if data, ok := a.texts.Load(f.Path); ok && f.Size <= project.MaxFile {
		return data.([]byte), nil
	}
	data, err := a.t.Source(f)
	if err == nil && data != nil && a.kept.Add(int64(len(data))) <= maxKept {
		a.texts.Store(f.Path, data)
	}
	return data, err
}

// kindOf is classify for a file of the project, worked out once.
func (a *analysis) kindOf(file string) fileKind {
	if k, ok := a.classes[file]; ok {
		return k
	}
	return classify(file)
}

// pathByte says what a byte can be in a path: 1 for a part of a name, 2 for a
// slash of any kind, 0 if it ends the path.
var pathByte = func() (t [256]byte) {
	for c := range t {
		if c := byte(c); c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || strings.IndexByte("_$@.+~#-", c) >= 0 {
			t[c] = 1
		}
	}
	t['/'], t['\\'] = 2, 2
	return t
}()

// pathsIn calls f with the bounds of every path in a text: names with
// slashes between them, and maybe in front. All texts of a project go through
// here, so it is not a regular expression.
func pathsIn(data []byte, f func(from, to int)) {
	for i := 0; i < len(data); i++ {
		if pathByte[data[i]] == 0 {
			continue
		}
		from, to, slash := i, 0, false
		for ; i < len(data) && pathByte[data[i]] != 0; i++ {
			if pathByte[data[i]] == 2 {
				slash = true
			} else if slash {
				to = i + 1
			}
		}
		if to > 0 {
			f(from, to)
		}
	}
}

// steps splits a path at its slashes. The first step is empty if it starts
// with one.
func steps(p string) []string {
	var out []string
	from := 0
	for i := 0; i < len(p); i++ {
		if p[i] != '/' && p[i] != '\\' {
			continue
		}
		out = append(out, p[from:i])
		for i+1 < len(p) && (p[i+1] == '/' || p[i+1] == '\\') {
			i++
		}
		from = i + 1
	}
	return append(out, p[from:])
}

// byFolder lists files by every folder they are in, and by every end of the
// way there: a/b/c/x.ts is in a/b/c, but also in b/c and c.
func byFolder(files map[string]bool) map[string][]string {
	out := map[string][]string{}
	for f := range files {
		dir := folder(f)
		seen := map[string]bool{}
		for from := dir; from != ""; {
			for d := from; d != "" && d != "."; d = path.Dir(d) {
				if !seen[d] {
					seen[d] = true
					out[d] = append(out[d], f)
				}
				if !strings.Contains(d, "/") {
					break
				}
			}
			_, rest, ok := strings.Cut(from, "/")
			if !ok {
				break
			}
			from = rest
		}
	}
	return out
}
