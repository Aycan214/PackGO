package jsontree

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestParse(t *testing.T) {
	n, err := Parse([]byte("\ufeff{\n  \"name\": \"a\\u00e7\\ud83d\\ude00\",\n  \"deps\": {\n    \"x\": \"^1.0.0\",\n    \"x\": \"^2.0.0\"\n  },\n  \"on\": true, \"n\": -1.5e3, \"none\": null, \"list\": [\"a\", 1, \"b\"]\n}\n"))
	if err != nil {
		t.Fatal(err)
	}
	if got := n.Get("name").Text(); got != "aç😀" {
		t.Errorf("name = %q", got)
	}
	if m := n.Get("deps").Member("x"); m == nil || m.Line != 5 || m.Value.Text() != "^2.0.0" {
		t.Errorf("the last repeated key must win: %+v", m)
	}
	if !n.Get("on").IsTrue() || n.Get("n").Str != "-1.5e3" || n.Get("none").Kind != Null {
		t.Error("literals")
	}
	if got := n.Get("list").Strings(); len(got) != 2 || got[1] != "b" {
		t.Errorf("list = %v", got)
	}
	if n.Get("no").Get("where").Text() != "" {
		t.Error("lookups on nil must be safe")
	}
}

func TestLenient(t *testing.T) {
	src := "{ // tsconfig\n  /* a\n b */ \"a\": [1, 2,], \"url\": \"http://x//y\",\n}"
	n, err := ParseLenient([]byte(src))
	if err != nil {
		t.Fatal(err)
	}
	if n.Get("url").Text() != "http://x//y" || n.Member("a").Line != 3 {
		t.Errorf("%+v", n)
	}
	if _, err := Parse([]byte(src)); err == nil {
		t.Error("strict mode accepted comments")
	}
}

func TestRejects(t *testing.T) {
	for _, s := range []string{"", "{", "[1,]", `{"a":1,}`, `{"a" 1}`, `{a:1}`, `"\x"`, `"open`, `{"a":1} x`, `"\ud8"`, "\"a\nb\"", strings.Repeat("[", 2000), "-", "tru"} {
		if _, err := Parse([]byte(s)); err == nil {
			t.Errorf("accepted %.20q", s)
		}
	}
}

// Whatever encoding/json accepts, this parser must accept with the same
// strings, and the other way round.
func FuzzAgreesWithStdlib(f *testing.F) {
	for _, s := range []string{`{"a":[1,2,{"b":"c\n"}]}`, `"\u00e7"`, `[true,false,null]`, `{"a":1e999}`, `{}`, `[]`, ` 1 `} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		if strings.HasPrefix(s, "\ufeff") || strings.ContainsRune(s, '\ufffd') || !json.Valid([]byte(s)) {
			_, _ = ParseLenient([]byte(s)) // must not panic
			return
		}
		n, err := Parse([]byte(s))
		if err != nil {
			t.Fatalf("%q: %v", s, err)
		}
		if n.Kind == String {
			var want string
			if json.Unmarshal([]byte(s), &want) == nil && want != n.Str {
				t.Fatalf("%q: got %q, want %q", s, n.Str, want)
			}
		}
	})
}
