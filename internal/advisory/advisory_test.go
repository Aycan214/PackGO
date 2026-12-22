package advisory

import (
	"encoding/json"
	"testing"

	"github.com/Aycan214/packgo/internal/inventory"
	"github.com/Aycan214/packgo/internal/scanner"
)

// The scores are those FIRST and NVD publish for these vectors.
func TestScore(t *testing.T) {
	for v, want := range map[string]float64{
		"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H":     9.8,
		"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H":     10,
		"CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:H":     7.2,
		"CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N":     6.1,
		"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H/E:P": 7.5,
		"CVSS:3.0/AV:L/AC:H/PR:L/UI:N/S:U/C:H/I:N/A:N":     4.7,
		"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N":     0,
	} {
		if got, ok := Score(v); !ok || got != want {
			t.Errorf("%s = %v %v, want %v", v, got, ok, want)
		}
	}
	for _, v := range []string{"", "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N", "CVSS:3.1/AV:X/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"} {
		if _, ok := Score(v); ok {
			t.Errorf("%q was scored", v)
		}
	}
}

func parse(t *testing.T, s string) *record {
	t.Helper()
	var r record
	if err := json.Unmarshal([]byte(s), &r); err != nil {
		t.Fatal(err)
	}
	return &r
}

func TestMergeAndFixed(t *testing.T) {
	goRec := parse(t, `{"id": "GO-1", "aliases": ["CVE-1", "GHSA-1"], "affected": [
		{"package": {"name": "example.com/m", "ecosystem": "Go"}, "ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": "1.2.0"}, {"introduced": "1.3.0"}, {"fixed": "1.3.5"}]}],
		 "ecosystem_specific": {"imports": [{"path": "example.com/m/x", "symbols": ["F"]}]}}]}`)
	ghsa := parse(t, `{"id": "GHSA-1", "aliases": ["CVE-1"], "database_specific": {"severity": "HIGH"}, "summary": "bad", "affected": [
		{"package": {"name": "example.com/m", "ecosystem": "Go"}, "ranges": [{"type": "SEMVER", "events": [{"introduced": "1.3.0"}, {"fixed": "1.3.5"}]}]}]}`)
	other := parse(t, `{"id": "GHSA-2", "aliases": ["CVE-2"], "affected": [
		{"package": {"name": "example.com/m", "ecosystem": "Go"}, "ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}, {"last_affected": "1.4.0"}]}]}]}`)
	vs := merge(Query{inventory.Go, "example.com/m", "v1.3.1"}, []*record{ghsa, other, goRec})
	if len(vs) != 2 {
		t.Fatalf("%d vulnerabilities, want 2", len(vs))
	}
	two, one := vs[0], vs[1]
	if one.ID != "GO-1" || one.Fixed != "v1.3.5" || one.Severity != scanner.SeverityHigh || one.Summary != "bad" || len(one.Aliases) != 2 || len(one.Imports) != 1 {
		t.Errorf("%+v", one)
	}
	if two.ID != "GHSA-2" || two.Fixed != "" || two.Rated {
		t.Errorf("%+v", two)
	}
	if v := join(Query{inventory.Go, "example.com/m", "v1.1.0"}, []*record{goRec}); v.Fixed != "v1.2.0" {
		t.Errorf("fixed %s, want the end of the range the version is in", v.Fixed)
	}
}

// Two GitHub advisories stay two, even if a Go record names both.
func TestMergeKeepsNumbersApart(t *testing.T) {
	list := []*record{parse(t, `{"id": "GHSA-1", "aliases": ["CVE-1"]}`), parse(t, `{"id": "GHSA-2", "aliases": ["CVE-2"]}`)}
	if vs := merge(Query{inventory.NPM, "x", "1.0.0"}, list); len(vs) != 2 {
		t.Errorf("%d", len(vs))
	}
}
