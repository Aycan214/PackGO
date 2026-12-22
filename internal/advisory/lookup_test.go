package advisory

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/Aycan214/packgo/internal/httpx"
	"github.com/Aycan214/packgo/internal/inventory"
)

// osvFake answers like OSV and notes what it was asked.
type osvFake struct {
	mu    sync.Mutex
	asked []string
	batch map[string][]string // "name@version" to IDs
	all   map[string][]string // name to the IDs that a question about the package brings
	texts map[string]string   // records by ID
	down  string              // a path that fails
}

func (f *osvFake) RoundTrip(r *http.Request) (*http.Response, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	var body []byte
	if r.Body != nil {
		body, _ = io.ReadAll(r.Body)
	}
	p := strings.TrimPrefix(r.URL.Path, "/v1/")
	if r.URL.Host != "api.osv.dev" {
		p = r.URL.Host
	}
	f.asked = append(f.asked, p)
	code, out := 200, ""
	switch {
	case p == f.down:
		code = 400
	case p == "querybatch":
		var q struct {
			Queries []struct {
				Package struct{ Name string }
				Version string
			}
		}
		_ = json.Unmarshal(body, &q)
		var results []string
		for _, x := range q.Queries {
			var hits []string
			for _, id := range f.batch[x.Package.Name+"@"+x.Version] {
				hits = append(hits, fmt.Sprintf(`{"id": %q, "modified": "2026-02-01T00:00:00Z"}`, id))
			}
			results = append(results, `{"vulns": [`+strings.Join(hits, ",")+`]}`)
		}
		out = `{"results": [` + strings.Join(results, ",") + `]}`
	case p == "query":
		var q struct {
			Package struct{ Name string }
			Page    string `json:"page_token"`
		}
		_ = json.Unmarshal(body, &q)
		ids, next := f.all[q.Package.Name], ""
		if len(ids) > 1 { // in two pages
			if q.Page == "" {
				ids, next = ids[:1], "2"
			} else {
				ids = ids[1:]
			}
		}
		var list []string
		for _, id := range ids {
			list = append(list, f.texts[id])
		}
		out = fmt.Sprintf(`{"vulns": [%s], "next_page_token": %q}`, strings.Join(list, ","), next)
	case strings.HasPrefix(p, "vulns/"):
		if out = f.texts[strings.TrimPrefix(p, "vulns/")]; out == "" {
			code = 404
		}
	default:
		code = 404
	}
	return &http.Response{StatusCode: code, Status: http.StatusText(code), Header: http.Header{}, Body: io.NopCloser(strings.NewReader(out)), Request: r}, nil
}

func (f *osvFake) count(prefix string) int {
	n := 0
	for _, p := range f.asked {
		if strings.HasPrefix(p, prefix) {
			n++
		}
	}
	return n
}

func osvRecord(id, name, events string) string {
	return fmt.Sprintf(`{"id": %q, "modified": "2026-02-01T00:00:00Z", "database_specific": {"severity": "HIGH"}, "affected": [
		{"package": {"name": "another", "ecosystem": "npm"}, "ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}]}]},
		{"package": {"name": %q, "ecosystem": "npm"}, "ranges": [{"type": "SEMVER", "events": [%s]}]}]}`, id, name, events)
}

func newFake() *osvFake {
	return &osvFake{
		batch: map[string][]string{"left@1.0.0": {"GHSA-1", "GHSA-2"}, "right@1.0.0": {}},
		all:   map[string][]string{"left": {"GHSA-1", "GHSA-2", "GHSA-3"}},
		texts: map[string]string{
			"GHSA-1": osvRecord("GHSA-1", "left", `{"introduced": "0"}, {"fixed": "1.1.0"}`),
			"GHSA-2": osvRecord("GHSA-2", "left", `{"introduced": "0"}, {"fixed": "1.2.0"}`),
			"GHSA-3": osvRecord("GHSA-3", "left", `{"introduced": "1.2.0"}, {"fixed": "1.3.0"}`),
		},
	}
}

func idsOf(vs []*Vuln) string {
	var ids []string
	for _, v := range vs {
		ids = append(ids, v.ID+"<"+v.Fixed)
	}
	return strings.Join(ids, " ")
}

// One question about a vulnerable package brings all of its records. With
// them PackGO knows about every other version as well, without asking.
func TestLookupAsksOncePerPackage(t *testing.T) {
	npm := func(name, version string) Query { return Query{inventory.NPM, name, version} }
	f := newFake()
	c := &Client{H: httpx.New(httpx.Options{Dir: "off", Transport: f})}
	var told []string
	c.Hit = func(_ inventory.Ecosystem, name string) { told = append(told, name) }
	got, err := c.Lookup(t.Context(), []Query{npm("left", "1.0.0"), npm("right", "1.0.0")})
	if err != nil || idsOf(got[npm("left", "1.0.0")]) != "GHSA-1<1.1.0 GHSA-2<1.2.0" || len(got) != 1 {
		t.Fatalf("%v %v", got, err)
	}
	if f.count("querybatch") != 1 || f.count("query") != 3 || f.count("vulns/") != 0 || !slices.Equal(told, []string{"left"}) {
		t.Errorf("asked %q, told %q", f.asked, told)
	}
	f.asked = nil
	got, err = c.Check(t.Context(), []Query{npm("left", "1.1.0"), npm("left", "1.2.0"), npm("left", "1.3.0")})
	if err != nil || idsOf(got[npm("left", "1.1.0")]) != "GHSA-2<1.2.0" || idsOf(got[npm("left", "1.2.0")]) != "GHSA-3<1.3.0" || len(got[npm("left", "1.3.0")]) != 0 {
		t.Errorf("%v %v", got, err)
	}
	if len(f.asked) != 0 {
		t.Errorf("asked %q again", f.asked)
	}
}

// What the answer about a package lacks, or if there is none, is asked for
// one by one.
func TestLookupFillsGaps(t *testing.T) {
	q := Query{inventory.NPM, "left", "1.0.0"}
	for name, change := range map[string]func(*osvFake){
		"a record is too new": func(f *osvFake) { f.all["left"] = []string{"GHSA-1"} },
		"no such question":    func(f *osvFake) { f.down = "query" },
		"an old answer":       func(f *osvFake) { f.all["left"] = nil },
	} {
		f := newFake()
		change(f)
		c := &Client{H: httpx.New(httpx.Options{Dir: "off", Transport: f})}
		got, err := c.Lookup(t.Context(), []Query{q})
		if err != nil || idsOf(got[q]) != "GHSA-1<1.1.0 GHSA-2<1.2.0" {
			t.Errorf("%s: %v %v, asked %q", name, idsOf(got[q]), err, f.asked)
		}
	}
	f := newFake()
	f.down = "querybatch"
	if _, err := (&Client{H: httpx.New(httpx.Options{Dir: "off", Transport: f})}).Lookup(t.Context(), []Query{q}); err == nil {
		t.Error("OSV doesn't answer, but there is no error")
	}
}

func TestAffects(t *testing.T) {
	r := parse(t, `{"id": "X", "affected": [
		{"package": {"name": "a", "ecosystem": "npm"}, "versions": ["9.9.9"], "ranges": [{"type": "SEMVER", "events": [{"introduced": "1.0.0"}, {"fixed": "1.2.0"}, {"introduced": "2.0.0-beta.1"}, {"last_affected": "2.1.0"}]}, {"type": "GIT", "events": [{"introduced": "0"}]}]},
		{"package": {"name": "b", "ecosystem": "npm"}, "ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}]}]},
		{"package": {"name": "a", "ecosystem": "npm"}, "versions": ["3.3.3"]}]}`)
	for v, want := range map[string]bool{"0.9.0": false, "1.0.0": true, "1.1.9": true, "1.2.0": false, "1.2.0-rc.1": true, "2.0.0-alpha": false, "2.0.0": true, "2.1.0": true, "2.1.1": false, "9.9.9": true, "3.3.3": true, "3.3.4": false} {
		if got := affects(Query{inventory.NPM, "a", v}, r); got != want {
			t.Errorf("%s: %v", v, got)
		}
	}
	short := parse(t, `{"id": "S", "affected": [{"package": {"name": "a", "ecosystem": "npm"}, "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "13.0"}, {"fixed": "14"}]}]}]}`)
	for v, want := range map[string]bool{"12.9.9": false, "13.0.0": true, "13.5.0": true, "14.0.0": false} {
		if got := affects(Query{inventory.NPM, "a", v}, short); got != want {
			t.Errorf("short bounds, %s: %v", v, got)
		}
	}
	std := parse(t, `{"id": "GO", "affected": [{"package": {"name": "stdlib", "ecosystem": "Go"}, "ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": "1.25.4"}, {"introduced": "1.26.0-rc.1"}, {"fixed": "1.26.2"}]}]}]}`)
	for v, want := range map[string]bool{"1.25.3": true, "1.25.4": false, "1.26.1": true, "1.26.999": false} {
		if got := affects(Query{inventory.Go, "stdlib", v}, std); got != want {
			t.Errorf("Go %s: %v", v, got)
		}
	}
}
