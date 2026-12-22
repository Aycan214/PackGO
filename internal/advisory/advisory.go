// Package advisory looks up known vulnerabilities and malicious packages in
// OSV, and how likely they are attacked in CISA's KEV list and in EPSS.
package advisory

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	gosemver "golang.org/x/mod/semver"

	"github.com/Aycan214/packgo/internal/httpx"
	"github.com/Aycan214/packgo/internal/inventory"
	"github.com/Aycan214/packgo/internal/scanner"
	"github.com/Aycan214/packgo/internal/semver"
)

// Client asks the services.
type Client struct {
	H *httpx.Client
	// Attacks is why nobody knows which vulnerabilities are used in attacks,
	// nil if that is known. Lookup sets it.
	Attacks error
}

// Query names a package version.
type Query struct {
	Eco           inventory.Ecosystem
	Name, Version string
}

// Vuln is one vulnerability of one package version, put together from all
// records that describe it.
type Vuln struct {
	ID, Summary, Details string
	Aliases              []string // sorted, without ID
	Severity             scanner.Severity
	// Rated is false if nobody published a severity.
	Rated bool
	CVSS  float64
	// Fixed is the first version after the installed one without it.
	Fixed string
	// Malware: the package itself is malicious.
	Malware   bool
	Published time.Time
	EPSS      float64
	KEV       bool
	// Imports lists the vulnerable Go packages and their symbols; a package
	// without symbols is affected as a whole. Empty if unknown.
	Imports []GoImport
}

// GoImport is a vulnerable package of a Go module.
type GoImport struct {
	Path    string   `json:"path"`
	Symbols []string `json:"symbols"`
	GOOS    []string `json:"goos,omitempty"`
	GOARCH  []string `json:"goarch,omitempty"`
}

// CVEs returns the CVE numbers of a vulnerability.
func (v *Vuln) CVEs() []string {
	var out []string
	for _, id := range append([]string{v.ID}, v.Aliases...) {
		if strings.HasPrefix(id, "CVE-") {
			out = append(out, id)
		}
	}
	return out
}

// record is the part of an OSV record that PackGO uses.
type record struct {
	ID        string    `json:"id"`
	Summary   string    `json:"summary"`
	Details   string    `json:"details"`
	Aliases   []string  `json:"aliases"`
	Published time.Time `json:"published"`
	Withdrawn string    `json:"withdrawn"`
	Severity  []struct {
		Type  string `json:"type"`
		Score string `json:"score"`
	} `json:"severity"`
	Database struct {
		Severity any `json:"severity"`
	} `json:"database_specific"`
	Affected []affected `json:"affected"`
}

type affected struct {
	Package struct {
		Name      string `json:"name"`
		Ecosystem string `json:"ecosystem"`
	} `json:"package"`
	Ranges []struct {
		Type   string `json:"type"`
		Events []struct {
			Introduced   string `json:"introduced,omitempty"`
			Fixed        string `json:"fixed,omitempty"`
			LastAffected string `json:"last_affected,omitempty"`
		} `json:"events"`
	} `json:"ranges"`
	Ecosystem struct {
		Imports []GoImport `json:"imports"`
	} `json:"ecosystem_specific"`
}

type hit struct {
	ID       string `json:"id"`
	Modified string `json:"modified"`
}

const (
	osv   = "https://api.osv.dev/v1/"
	chunk = 1000 // the most OSV takes
)

// Lookup finds the vulnerabilities of all versions. The result has a key for
// each query that has any.
func (c *Client) Lookup(ctx context.Context, queries []Query) (map[Query][]*Vuln, error) {
	queries = slices.Clone(queries)
	slices.SortFunc(queries, func(a, b Query) int {
		return cmp.Or(cmp.Compare(a.Eco, b.Eco), cmp.Compare(a.Name, b.Name), cmp.Compare(a.Version, b.Version))
	})
	queries = slices.Compact(queries)
	hits := make([][]hit, len(queries))
	chunks := slices.Collect(slices.Chunk(queries, chunk))
	err := httpx.Each(ctx, len(chunks), func(i int) error { return c.ids(ctx, chunks[i], hits[i*chunk:]) })
	if err != nil {
		return nil, err
	}
	modified := map[string]string{}
	for _, list := range hits {
		for _, h := range list {
			modified[h.ID] = h.Modified
		}
	}
	// The KEV list is large, so it comes while the records do.
	var kev map[string]bool
	var kevErr error
	var wg sync.WaitGroup
	if len(modified) > 0 {
		wg.Go(func() { kev, kevErr = c.kev(ctx) })
	}
	defer wg.Wait()
	records, err := c.records(ctx, modified)
	if err != nil {
		return nil, err
	}
	out := map[Query][]*Vuln{}
	for i, q := range queries {
		var list []*record
		for _, h := range hits[i] {
			if r := records[h.ID]; r != nil && r.Withdrawn == "" {
				list = append(list, r)
			}
		}
		if vs := merge(q, list); len(vs) > 0 {
			out[q] = vs
		}
	}
	if err := c.rate(ctx, out); err != nil {
		return nil, err
	}
	wg.Wait()
	for _, vs := range out {
		for _, v := range vs {
			for _, id := range v.CVEs() {
				v.KEV = v.KEV || kev[id]
				if kevErr != nil {
					c.Attacks = kevErr
				}
			}
		}
	}
	return out, ctx.Err()
}

// ids asks which records match each query.
func (c *Client) ids(ctx context.Context, queries []Query, out [][]hit) error {
	type question struct {
		Package struct {
			Name      string `json:"name"`
			Ecosystem string `json:"ecosystem"`
		} `json:"package"`
		Version string `json:"version"`
		Page    string `json:"page_token,omitempty"`
	}
	todo := make([]question, len(queries))
	index := make([]int, len(queries))
	for i, q := range queries {
		todo[i].Package.Name, todo[i].Package.Ecosystem = q.Name, string(q.Eco)
		todo[i].Version = q.Version
		if q.Eco == inventory.Go {
			todo[i].Version = strings.TrimSuffix(strings.TrimPrefix(q.Version, "v"), "+incompatible")
		}
		index[i] = i
	}
	for len(todo) > 0 {
		body, _ := json.Marshal(map[string]any{"queries": todo})
		var a struct {
			Results []struct {
				Vulns []hit  `json:"vulns"`
				Next  string `json:"next_page_token"`
			} `json:"results"`
		}
		if err := c.H.GetJSON(ctx, httpx.Request{URL: osv + "querybatch", Body: body, TTL: time.Hour}, &a); err != nil {
			return err
		}
		if len(a.Results) != len(todo) {
			return errors.New("OSV: unexpected answer: the number of results is wrong")
		}
		var more []question
		var moreIndex []int
		for i, r := range a.Results {
			out[index[i]] = append(out[index[i]], r.Vulns...)
			if r.Next != "" {
				q := todo[i]
				q.Page = r.Next
				more, moreIndex = append(more, q), append(moreIndex, index[i])
			}
		}
		todo, index = more, moreIndex
	}
	return nil
}

// records fetches the full text of advisories.
func (c *Client) records(ctx context.Context, modified map[string]string) (map[string]*record, error) {
	ids := make([]string, 0, len(modified))
	for id := range modified {
		ids = append(ids, id)
	}
	slices.Sort(ids)
	out := make(map[string]*record, len(ids))
	var mu sync.Mutex
	err := httpx.Each(ctx, len(ids), func(i int) error {
		r, err := c.record(ctx, ids[i], modified[ids[i]])
		if errors.Is(err, httpx.ErrNotFound) {
			return nil // withdrawn between the two questions
		}
		mu.Lock()
		out[ids[i]] = r
		mu.Unlock()
		return err
	})
	return out, err
}

func (c *Client) record(ctx context.Context, id, modified string) (*record, error) {
	ttl := 24 * time.Hour
	if modified != "" {
		ttl = 30 * 24 * time.Hour // a change gives it a new tag
	}
	var r record
	err := c.H.GetJSON(ctx, httpx.Request{URL: osv + "vulns/" + url.PathEscape(id), Tag: modified, TTL: ttl, Reduce: func(data []byte) ([]byte, error) {
		var r record
		if err := json.Unmarshal(data, &r); err != nil {
			return nil, err
		}
		if len(r.Details) > 4000 {
			r.Details = strings.ToValidUTF8(r.Details[:4000], "")
		}
		return json.Marshal(r)
	}}, &r)
	if err != nil {
		return nil, err
	}
	return &r, nil
}

// merge joins the records about the same vulnerability: GHSA and Go's own
// database describe the same one under two numbers.
func merge(q Query, list []*record) []*Vuln {
	group := make([]int, len(list))
	for i := range group {
		group[i] = i
	}
	for i, a := range list {
		for j := range i {
			b := list[j]
			// Two numbers of the same database are two vulnerabilities, unless
			// a third record joins them.
			if source(a.ID) == source(b.ID) || group[i] == group[j] {
				continue
			}
			if slices.Contains(a.Aliases, b.ID) || slices.Contains(b.Aliases, a.ID) || slices.ContainsFunc(a.Aliases, func(id string) bool { return slices.Contains(b.Aliases, id) }) {
				old := group[i]
				for k := range group {
					if group[k] == old {
						group[k] = group[j]
					}
				}
			}
		}
	}
	var out []*Vuln
	for g := range list {
		var rs []*record
		for i, r := range list {
			if group[i] == g {
				rs = append(rs, r)
			}
		}
		if len(rs) > 0 {
			out = append(out, join(q, rs))
		}
	}
	slices.SortFunc(out, func(a, b *Vuln) int { return cmp.Compare(a.ID, b.ID) })
	return out
}

func source(id string) string { s, _, _ := strings.Cut(id, "-"); return s }

// join makes one vulnerability of the records that describe it. The Go team's
// record comes first for Go: it names the affected functions.
func join(q Query, rs []*record) *Vuln {
	order := func(r *record) int {
		switch source(r.ID) {
		case "MAL":
			return 0
		case "GO":
			return 1
		case "GHSA":
			return 2
		}
		return 3
	}
	slices.SortStableFunc(rs, func(a, b *record) int { return cmp.Compare(order(a), order(b)) })
	v := &Vuln{ID: rs[0].ID, Published: rs[0].Published}
	for _, r := range rs {
		v.Malware = v.Malware || source(r.ID) == "MAL"
		if v.Summary == "" {
			v.Summary = r.Summary
		}
		if v.Details == "" {
			v.Details = r.Details
		}
		v.Aliases = append(append(v.Aliases, r.ID), r.Aliases...)
		v.severity(r)
		fixed, imports := applies(q, r)
		if v.Fixed == "" {
			v.Fixed = fixed
		}
		if len(v.Imports) == 0 {
			v.Imports = imports
		}
	}
	slices.Sort(v.Aliases)
	v.Aliases = slices.DeleteFunc(slices.Compact(v.Aliases), func(id string) bool { return id == v.ID })
	return v
}

func (v *Vuln) severity(r *record) {
	if v.Rated {
		return
	}
	for _, s := range r.Severity {
		if score, ok := Score(s.Score); ok && v.CVSS == 0 {
			v.CVSS = score
		}
	}
	if s, ok := r.Database.Severity.(string); ok {
		switch strings.ToUpper(s) {
		case "CRITICAL":
			v.Severity, v.Rated = scanner.SeverityCritical, true
		case "HIGH":
			v.Severity, v.Rated = scanner.SeverityHigh, true
		case "MODERATE", "MEDIUM":
			v.Severity, v.Rated = scanner.SeverityMedium, true
		case "LOW":
			v.Severity, v.Rated = scanner.SeverityLow, true
		}
	}
	if !v.Rated && v.CVSS > 0 {
		v.Rated = true
		switch {
		case v.CVSS >= 9:
			v.Severity = scanner.SeverityCritical
		case v.CVSS >= 7:
			v.Severity = scanner.SeverityHigh
		case v.CVSS >= 4:
			v.Severity = scanner.SeverityMedium
		default:
			v.Severity = scanner.SeverityLow
		}
	}
}

// compare orders versions of an ecosystem.
func compare(eco inventory.Ecosystem, a, b string) int {
	if eco == inventory.Go {
		return gosemver.Compare("v"+strings.TrimPrefix(a, "v"), "v"+strings.TrimPrefix(b, "v"))
	}
	c, _ := semver.Compare(a, b)
	return c
}

// applies finds the version that ends the affected range around the
// installed version, and the affected Go packages.
func applies(q Query, r *record) (fixed string, imports []GoImport) {
	for _, a := range r.Affected {
		if a.Package.Name != q.Name || a.Package.Ecosystem != string(q.Eco) {
			continue
		}
		in := false
		for _, rg := range a.Ranges {
			if rg.Type != "SEMVER" && rg.Type != "ECOSYSTEM" {
				continue
			}
			start, inside := "", false
			for _, e := range rg.Events {
				switch {
				case e.Introduced != "":
					start = e.Introduced
					inside = start == "0" || compare(q.Eco, q.Version, start) >= 0
				case e.Fixed != "":
					if inside && compare(q.Eco, q.Version, e.Fixed) < 0 {
						in = true
						if fixed == "" || compare(q.Eco, e.Fixed, fixed) < 0 {
							fixed = e.Fixed
						}
					}
					inside = false
				case e.LastAffected != "":
					in = in || inside && compare(q.Eco, q.Version, e.LastAffected) <= 0
					inside = false
				}
			}
			in = in || inside
		}
		if in || len(a.Ranges) == 0 {
			imports = append(imports, a.Ecosystem.Imports...)
		}
	}
	if fixed != "" && q.Eco == inventory.Go && q.Name != "stdlib" {
		fixed = "v" + strings.TrimPrefix(fixed, "v")
	}
	return fixed, imports
}

// rate adds what the found records don't say: severities from aliases and
// EPSS. Without EPSS, or the KEV list, the result is still right, only less
// precise. A failure of KEV goes to Attacks; that of EPSS stands in the
// client's statistics, because no rule depends on it.
func (c *Client) rate(ctx context.Context, all map[Query][]*Vuln) error {
	var open []*Vuln
	var cves []string
	for _, vs := range all {
		for _, v := range vs {
			if v.Malware {
				continue
			}
			if !v.Rated {
				open = append(open, v)
			}
			cves = append(cves, v.CVEs()...)
		}
	}
	var epss map[string]float64
	var wg sync.WaitGroup
	if len(cves) > 0 {
		wg.Go(func() { epss, _ = c.epss(ctx, cves) })
	}
	err := httpx.Each(ctx, len(open), func(i int) error {
		v := open[i]
		// GHSA first: it is a judgement, a CVSS vector only a calculation.
		ids := slices.Clone(v.Aliases)
		slices.SortStableFunc(ids, func(a, b string) int { return cmp.Compare(source(b), source(a)) })
		for _, id := range ids {
			if s := source(id); s != "GHSA" && s != "CVE" {
				continue
			}
			r, err := c.record(ctx, id, "")
			if errors.Is(err, httpx.ErrNotFound) || errors.Is(err, httpx.ErrOffline) {
				continue
			} else if err != nil {
				return err
			}
			if v.severity(r); v.Rated {
				break
			}
		}
		return nil
	})
	wg.Wait()
	if err != nil {
		return err
	}
	for _, vs := range all {
		for _, v := range vs {
			for _, id := range v.CVEs() {
				v.EPSS = max(v.EPSS, epss[id])
			}
		}
	}
	return ctx.Err()
}

func (c *Client) kev(ctx context.Context) (map[string]bool, error) {
	var ids []string
	var err error
	// The same list in CISA's repository and on its website, which some
	// networks can't reach.
	for _, at := range []string{"https://raw.githubusercontent.com/cisagov/kev-data/main/known_exploited_vulnerabilities.json", "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"} {
		if err = c.H.GetJSON(ctx, httpx.Request{URL: at, TTL: 12 * time.Hour, Patience: 25 * time.Second, Reduce: func(data []byte) ([]byte, error) {
			var a struct{ Vulnerabilities []struct{ CVEID string } }
			if err := json.Unmarshal(data, &a); err != nil {
				return nil, err
			}
			ids := []string{}
			for _, v := range a.Vulnerabilities {
				ids = append(ids, v.CVEID)
			}
			if len(ids) < 1000 {
				return nil, errors.New("the KEV list is too short")
			}
			return json.Marshal(ids)
		}}, &ids); err == nil {
			break
		}
	}
	out := make(map[string]bool, len(ids))
	for _, id := range ids {
		out[id] = true
	}
	return out, err
}

func (c *Client) epss(ctx context.Context, cves []string) (map[string]float64, error) {
	cves = slices.Clone(cves)
	slices.Sort(cves)
	cves = slices.Compact(cves)
	chunks := slices.Collect(slices.Chunk(cves, 80))
	out := map[string]float64{}
	var mu sync.Mutex
	err := httpx.Each(ctx, len(chunks), func(i int) error {
		var a struct{ Data []struct{ CVE, EPSS string } }
		if err := c.H.GetJSON(ctx, httpx.Request{URL: "https://api.first.org/data/v1/epss?cve=" + strings.Join(chunks[i], ","), TTL: 24 * time.Hour, Patience: 12 * time.Second}, &a); err != nil {
			return err
		}
		mu.Lock()
		defer mu.Unlock()
		for _, d := range a.Data {
			out[d.CVE], _ = strconv.ParseFloat(d.EPSS, 64)
		}
		return nil
	})
	return out, err
}
