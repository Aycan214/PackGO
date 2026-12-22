package usage

import (
	"context"
	"path"
	"regexp"
	"slices"
	"strings"
	"sync"

	"github.com/Aycan214/packgo/internal/inventory"
	"github.com/Aycan214/packgo/internal/jsimports"
)

// echoes takes a last look before a package is called unused: its name must
// not stand anywhere in the project where it could mean a use. A script in
// another folder can read node_modules/harfbuzzjs, and a CI job can run
// "npx ovsx". Documentation doesn't count.
func (a *analysis) echoes(ctx context.Context, scans []*scanned) error {
	type claim struct {
		*Use
		m *inventory.Manifest
	}
	open := map[string][]claim{}
	commands := map[string][]claim{} // by a name that isn't the package's own
	for m, r := range a.results {
		for name, u := range r.Uses {
			if (u.Verdict == Unused || u.Verdict == ProbablyUnused) && u.shadow.File == "" {
				open[name] = append(open[name], claim{u, m})
				if !a.guessed(u.Dep) {
					for _, b := range a.bins(u.Dep) {
						if b != name && !ciCommand[b] {
							commands[b] = append(commands[b], claim{u, m})
						}
					}
				}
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
	var bins []string
	for b := range commands {
		bins = append(bins, b)
	}
	slices.Sort(bins)

	type hit struct {
		name string
		at   Place
		weak bool // the word stands there, but means something else
		made bool // it stands in code that gets written somewhere else
		bin  bool // name is a command
	}
	samples, made := map[string][]jsimports.Lines{}, map[string][]jsimports.Lines{}
	for _, s := range scans {
		// Code in a string goes somewhere else, unless a test runs it.
		if s.kind == kindCode && len(s.code.Samples) > 0 && !slices.ContainsFunc(s.code.Imports, func(i jsimports.Import) bool { return runsCommands.MatchString(i.Spec) }) {
			samples[s.file.Path] = s.code.Samples
		} else {
			made[s.file.Path] = s.code.Samples
		}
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
					found[i] = append(found[i], hit{at: Place{File: files[i].Path}})
					continue
				}
				if isBinary(data) {
					continue
				}
				text := string(data)
				for _, name := range names {
					if at, weak := echo(text, name, files[i].Path, kind, samples[files[i].Path]); at >= 0 {
						found[i] = append(found[i], hit{name: name, at: Place{files[i].Path, 1 + strings.Count(text[:at], "\n")}, weak: weak, made: !weak && sampled(text, name, made[files[i].Path])})
					}
				}
				for _, b := range bins {
					if at := runs(text, b, files[i].Path, kind); at >= 0 {
						found[i] = append(found[i], hit{name: b, at: Place{files[i].Path, 1 + strings.Count(text[:at], "\n")}, bin: true})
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
			if h.bin {
				for _, u := range commands[h.name] {
					if u.Verdict != Unclear && (len(ms) == 0 || above(ms[0], u.m)) {
						u.Verdict, u.Reason, u.Args = Unclear, "%s may run its command %s", []any{h.at.File, h.name}
					}
				}
				continue
			}
			if strings.Contains("/"+h.at.File, "/.changeset/") && a.own[h.name] {
				continue // a list of what gets released together
			}
			for _, u := range open[h.name] {
				if h.weak {
					if u.Verdict == Unused {
						u.Verdict, u.Reason, u.Args = ProbablyUnused, "%s has this word, but loads nothing with it", []any{h.at.File}
					}
					continue
				}
				if kind := classify(h.at.File); len(ms) > 0 && !above(ms[0], u.m) && !above(u.m, ms[0]) && kind != kindShell && !h.made && (kind == kindConfig || !a.mustList(u.m, ms[0])) {
					continue // code of another part gets its packages from there
				}
				if len(ms) > 0 && ms[0] != u.m && !a.mustList(u.m, ms[0]) && a.declaresApart(ms[0], u.m, h.name) && a.uses(ms[0], h.name) || h.name == "tsx" && path.Base(h.at.File) == "components.json" {
					continue // it means the other one's, or a setting of shadcn
				}
				if kind := classify(h.at.File); (kind == kindCode || kind == kindTest) && !h.made && !strings.HasPrefix(h.at.File, u.m.Dir+"/") && a.outOfReach(u.m, h.name) {
					continue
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

// runsCommands are modules with which code runs other programs.
var runsCommands = regexp.MustCompile(`^(node:)?child_process$|^(execa|cross-spawn|zx|shelljs|spawndamnit|tinyexec|nano-spawn)(/|$)`)

// echo finds a name in a text where it can mean the package: on its own in
// quotes, behind node_modules, or as a command. A name that is no ordinary
// word counts wherever it stands alone. weak is true if the text only has the
// word in another sense: a value, or code in a string.
func echo(text, name, file string, kind fileKind, samples []jsimports.Lines) (at int, weak bool) {
	at = -1
	code := jsimports.Handles(file)
	for from := 0; ; {
		i := strings.Index(text[from:], name)
		if i < 0 {
			return at, at >= 0
		}
		i += from
		from = i + len(name)
		if !code && commented(text, i) {
			continue
		}
		before, after := text[max(0, i-60):i], text[from:min(len(text), from+1)]
		if after != "" && nameChar(after[0]) && !strings.HasPrefix(text[from:], ". ") {
			continue
		}
		last := byte(' ')
		if before != "" {
			last = before[len(before)-1]
		}
		quoted := strings.IndexByte("\"'`", last) >= 0 && after != "" && (after[0] == last || after[0] == '/')
		switch {
		case strings.HasSuffix(before, "node_modules/"), strings.HasSuffix(before, "node_modules/.bin/"), strings.HasSuffix(before, `node_modules\`):
			return i, false
		case quoted && untyped.MatchString(before), quoted && plainWord(name) && !settings(file, kind) && after[0] == last && (!meant(text[:i]) || !code && ciCommand[name]),
			(quoted || !plainWord(name) && !(last == '/' || last == '@' || last == '\\' || nameChar(last))) && inSample(text, i, samples):
			if at < 0 {
				at = i
			}
		case quoted:
			return i, false
		case last == '/' || last == '@' || last == '\\' || nameChar(last):
		case code && !plainWord(name): // text of a page, or a comment
			if at < 0 {
				at = i
			}
		case !plainWord(name):
			return i, false
		case kind == kindShell && runner.MatchString(before) && !composeFile.MatchString(file) && !(ciCommand[name] && !strings.HasSuffix(strings.TrimSpace(before), "npx")):
			return i, false
		case kind == kindShell && (ciCommand[name] || composeFile.MatchString(file)):
			if at < 0 {
				at = i
			}
		}
	}
}

// commented reports whether the line of a file that isn't JavaScript is a
// comment up to there.
func commented(text string, at int) bool {
	line := strings.TrimLeft(text[strings.LastIndexByte(text[:at], '\n')+1:at], " \t")
	return strings.HasPrefix(line, "#") && !strings.HasPrefix(line, "#!") || strings.HasPrefix(line, "//")
}

// runs finds a command that a script runs, or a program in another language.
func runs(text, bin, file string, kind fileKind) int {
	if jsimports.Handles(file) || kind != kindShell && kind != kindData {
		return -1
	}
	for from := 0; ; {
		i := strings.Index(text[from:], bin)
		if i < 0 {
			return -1
		}
		i += from
		from = i + len(bin)
		if from < len(text) && nameChar(text[from]) || i == 0 || nameChar(text[i-1]) || commented(text, i) {
			continue
		}
		if quoted := text[i-1] == '"' || text[i-1] == '\''; quoted && from < len(text) && text[from] == text[i-1] && meant(text[:i]) || kind == kindShell && runner.MatchString(text[max(0, i-60):i]) {
			return i
		}
	}
}

// sampled reports whether a name stands in quotes in some code in a string.
func sampled(text, name string, samples []jsimports.Lines) bool {
	for from := 0; len(samples) > 0; {
		i := strings.Index(text[from:], name)
		if i < 0 {
			return false
		}
		i += from
		from = i + len(name)
		if i > 0 && strings.IndexByte("\"'`", text[i-1]) >= 0 && from < len(text) && (text[from] == text[i-1] || text[from] == '/') && inSample(text, i, samples) {
			return true
		}
	}
	return false
}

// untyped stands in front of a module that is said to have no types.
var untyped = regexp.MustCompile(`declare\s+module\s+["']$`)

func inSample(text string, at int, samples []jsimports.Lines) bool {
	if len(samples) == 0 {
		return false
	}
	line := 1 + strings.Count(text[:at], "\n")
	return slices.ContainsFunc(samples, func(l jsimports.Lines) bool { return l.From <= line && line <= l.To })
}

func nameChar(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '_' || c == '.'
}
