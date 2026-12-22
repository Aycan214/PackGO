package semver

import (
	"bufio"
	"os"
	"strconv"
	"strings"
	"testing"
)

// testdata/cases.txt holds the answers of npm's own semver module.
func TestAgreesWithNodeSemver(t *testing.T) {
	f, err := os.Open("testdata/cases.txt")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	text := func(s string) string {
		u, err := strconv.Unquote(s)
		if err != nil {
			t.Fatal(err)
		}
		return u
	}
	var valid []string
	n := 0
	for sc := bufio.NewScanner(f); sc.Scan(); n++ {
		p := strings.Split(sc.Text(), "\t")
		switch p[0] {
		case "v":
			v := text(p[1])
			if _, ok := Parse(v); ok != (p[2] == "1") {
				t.Errorf("Parse(%q) = %v, npm says %s", v, ok, p[2])
			}
			if p[2] == "1" {
				valid = append(valid, v)
			}
		case "c":
			if c, ok := Compare(text(p[1]), text(p[2])); !ok || strconv.Itoa(c) != p[3] {
				t.Errorf("Compare(%s, %s) = %d, npm says %s", p[1], p[2], c, p[3])
			}
		case "r":
			if _, ok := ParseRange(text(p[1])); ok != (p[2] == "1") {
				t.Errorf("ParseRange(%s) = %v, npm says %s", p[1], ok, p[2])
			}
		case "m":
			var got []string
			for _, v := range valid {
				if m, _ := Satisfies(v, text(p[1])); m {
					got = append(got, v)
				}
			}
			if s := strings.Join(got, " "); s != p[2] {
				t.Errorf("range %s matches\n  %s\nnpm says\n  %s", p[1], s, p[2])
			}
		}
	}
	if n < 500 {
		t.Fatalf("only %d cases", n)
	}
}

func TestMaxAndAny(t *testing.T) {
	r, _ := ParseRange("^1.2.0")
	if got := r.Max([]string{"1.1.0", "1.9.0", "1.10.0", "2.0.0", "junk", "1.11.0-beta"}); got != "1.10.0" {
		t.Errorf("Max = %q", got)
	}
	for s, want := range map[string]bool{"*": true, "": true, ">=1": true, "^1": false, "1.x || >2": true, "<3": false} {
		if r, _ := ParseRange(s); r.Any() != want {
			t.Errorf("Any(%q) = %v", s, !want)
		}
	}
}
