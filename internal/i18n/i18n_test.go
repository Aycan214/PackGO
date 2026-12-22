package i18n_test

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/Aycan214/packgo/internal/audit"
	"github.com/Aycan214/packgo/internal/i18n"
	"github.com/Aycan214/packgo/internal/reporter"
	"github.com/Aycan214/packgo/internal/scanner"
)

var (
	templateText = regexp.MustCompile(`\{\{tf? "([^"]+)"`)
	verb         = regexp.MustCompile(`%(?:\[(\d+)\])?([-+# 0-9.]*[a-zA-Z%])`)
)

// verbs lists the verbs of a format in the order of its values. A translation
// may name them in another order, like %[2]s.
func verbs(format string) []string {
	out, next := map[int]string{}, 1
	for _, m := range verb.FindAllStringSubmatch(format, -1) {
		if m[1] != "" {
			next, _ = strconv.Atoi(m[1])
		}
		out[next] = m[2]
		next++
	}
	list := make([]string, len(out))
	for i, v := range out {
		if i > len(list) {
			return []string{format}
		}
		list[i-1] = v
	}
	return list
}

// uiTexts collects every text the program passes to i18n, plus those it
// looks up through a variable.
func uiTexts(t *testing.T) []string {
	t.Helper()
	out := []string{reporter.Disclaimer, reporter.ReviewNote}
	literal := func(e ast.Expr) {
		if lit, ok := e.(*ast.BasicLit); ok && lit.Kind == token.STRING {
			s, err := strconv.Unquote(lit.Value)
			if err != nil {
				t.Fatal(err)
			}
			out = append(out, s)
		}
	}
	for _, s := range scanner.AllSeverities {
		out = append(out, s.String(), strings.ToUpper(s.String()))
	}
	for _, c := range scanner.AllCategories {
		out = append(out, c.Name())
	}
	root := filepath.Join("..", "..")
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasSuffix(p, ".go") || strings.HasSuffix(p, "_test.go") {
			return err
		}
		file, err := parser.ParseFile(token.NewFileSet(), p, nil, 0)
		if err != nil {
			return err
		}
		ast.Inspect(file, func(n ast.Node) bool {
			switch n := n.(type) {
			case *ast.CallExpr:
				if len(n.Args) == 0 {
					return true
				}
				if name, ok := n.Fun.(*ast.Ident); ok && name.Name == "set" && len(n.Args) > 1 && file.Name.Name == "usage" {
					literal(n.Args[1]) // the reason of a verdict
				}
				if sel, ok := n.Fun.(*ast.SelectorExpr); ok && (sel.Sel.Name == "T" || sel.Sel.Name == "Tf") {
					if pkg, ok := sel.X.(*ast.Ident); ok && pkg.Name == "i18n" {
						literal(n.Args[0])
					}
				}
			case *ast.AssignStmt: // texts that a report translates later
				for i, l := range n.Lhs {
					if sel, ok := l.(*ast.SelectorExpr); ok && len(n.Rhs) == len(n.Lhs) && slices.Contains([]string{"Problem", "Fix", "Unsure", "Reason"}, sel.Sel.Name) {
						literal(n.Rhs[i])
					}
				}
			case *ast.KeyValueExpr:
				if key, ok := n.Key.(*ast.Ident); ok && key.Name == "Reason" {
					literal(n.Value)
				}
			case *ast.ValueSpec:
				for i, name := range n.Names {
					if strings.HasPrefix(name.Name, "Why") && i < len(n.Values) {
						literal(n.Values[i])
					}
				}
			}
			return true
		})
		src, err := os.ReadFile(p)
		for _, m := range templateText.FindAllStringSubmatch(string(src), -1) {
			out = append(out, m[1])
		}
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	slices.Sort(out)
	return slices.Compact(out)
}

func TestTurkishIsComplete(t *testing.T) {
	if err := i18n.LoadError(); err != nil {
		t.Fatal(err)
	}
	rules, ui := i18n.Catalog("tr")
	texts := uiTexts(t)
	for _, s := range texts {
		tr := ui[s]
		if tr == "" {
			t.Errorf("ui.json has no Turkish for %q", s)
			continue
		}
		if a, b := verbs(s), verbs(tr); !slices.Equal(a, b) {
			t.Errorf("%q has verbs %v, its translation %v", s, a, b)
		}
	}
	for s := range ui {
		if !slices.Contains(texts, s) {
			t.Errorf("ui.json translates %q, which the program no longer uses", s)
		}
	}
	for _, r := range audit.Rules() {
		if tr := rules[r.ID]; tr.Title == "" || tr.Description == "" || tr.Remediation == "" {
			t.Errorf("rule %s is not fully translated", r.ID)
		}
	}
}

func TestSetLang(t *testing.T) {
	defer i18n.SetLang("en")
	if err := i18n.SetLang("de"); err == nil {
		t.Error("an unknown language was accepted")
	}
	if err := i18n.SetLang(" TR "); err != nil || i18n.T("READY") != "HAZIR" {
		t.Errorf("err=%v READY=%q", err, i18n.T("READY"))
	}
}
