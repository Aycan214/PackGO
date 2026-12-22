// Package testnet plays the public package services for tests, so that they
// need no network and always get the same answers.
package testnet

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"

	"golang.org/x/mod/module"
	gosemver "golang.org/x/mod/semver"

	"github.com/Aycan214/packgo/internal/httpx"
	"github.com/Aycan214/packgo/internal/semver"
)

// Version is one npm version.
type Version struct {
	Published  string // "2024-01-02"
	Deprecated string
	Install    string // an install script
	License    string // "" is MIT
	Integrity  string // "" is one made from name and version
	Repo       string // "github.com/owner/name"
	Bin        []string
	Peers      map[string]string // name -> range
	Deps       map[string]string
	Provenance bool
}

// GoVersion is one version of a Go module.
type GoVersion struct {
	Published string
	Mod       string // the text of its go.mod, "" for the simplest one
	License   string
	Repo      string
}

// Vuln is an advisory.
type Vuln struct {
	ID, Package string
	Go          bool
	Introduced  string // "" is from the start
	Fixed       string // "" is not at all
	Severity    string // LOW, MODERATE, HIGH or CRITICAL
	Summary     string
	Aliases     []string
	Imports     string // JSON of ecosystem_specific.imports
	KEV         bool
	EPSS        float64
}

// Repo is the state of a repository.
type Repo struct{ Archived, Quiet bool }

// World is everything the services know.
type World struct {
	NPM       map[string]map[string]Version
	Latest    map[string]string // "" is the highest version
	Go        map[string]map[string]GoVersion
	Vulns     []Vuln
	Repos     map[string]Repo
	Downloads map[string]int
	// Down answers with an error for hosts in it.
	Down map[string]bool
	// Busy refuses every question to a host for as many seconds.
	Busy map[string]int
	// Fresh are npm versions, "name@version", that deps.dev hasn't seen yet.
	Fresh map[string]bool

	mu    sync.Mutex
	Asked []string // every address and body, in the order they came
}

// Client returns a client that asks the world and keeps no answers between
// tests.
func (w *World) Client(t testing.TB) *httpx.Client {
	return httpx.New(httpx.Options{Dir: t.TempDir(), Transport: w})
}

// Integrity is the checksum the registry gives for a version.
func Integrity(name, version string) string {
	return "sha512-" + fmt.Sprintf("%x", name+"@"+version)
}

// RoundTrip answers a request.
func (w *World) RoundTrip(req *http.Request) (*http.Response, error) {
	var body []byte
	if req.Body != nil {
		body, _ = io.ReadAll(req.Body)
	}
	w.mu.Lock()
	w.Asked = append(w.Asked, req.URL.String()+" "+string(body))
	w.mu.Unlock()
	status, answer, header := 404, any(nil), http.Header{}
	if w.Down[req.URL.Host] {
		status = 403
	} else if n := w.Busy[req.URL.Host]; n > 0 {
		status = 429
		header.Set("Retry-After", strconv.Itoa(n))
	} else if a := w.answer(req.URL, body); a != nil {
		status, answer = 200, a
	}
	data, isText := answer.(string)
	if !isText {
		b, _ := json.Marshal(answer)
		data = string(b)
	}
	return &http.Response{StatusCode: status, Status: http.StatusText(status), Header: header, Body: io.NopCloser(bytes.NewReader([]byte(data))), Request: req}, nil
}

type m = map[string]any

func date(s string) string {
	if s == "" {
		s = "2024-01-02"
	}
	return s + "T03:04:05Z"
}

func (w *World) answer(u *url.URL, body []byte) any {
	p := strings.TrimPrefix(u.EscapedPath(), "/")
	switch u.Host {
	case "registry.npmjs.org":
		name, version, _ := cutLast(p)
		name, _ = url.PathUnescape(name)
		if version == "latest" {
			version = w.newest(name)
		}
		if v, ok := w.NPM[name][version]; ok {
			return w.npm(name, version, v)
		}
		if name, _ = url.PathUnescape(p); len(w.NPM[name]) > 0 { // all versions
			all := m{}
			for version, v := range w.NPM[name] {
				a := w.npm(name, version, v).(m)
				if v.Install != "" {
					a["hasInstallScript"] = true
				}
				all[version] = a
			}
			return m{"name": name, "dist-tags": m{"latest": w.newest(name)}, "versions": all}
		}
	case "api.npmjs.org":
		_, name, _ := cutLast(p)
		name, _ = url.PathUnescape(name)
		if n, ok := w.Downloads[name]; ok {
			return m{"downloads": n}
		}
	case "api.deps.dev":
		return w.depsDev(strings.TrimPrefix(p, "v3alpha/"), body)
	case "api.osv.dev":
		return w.osv(strings.TrimPrefix(p, "v1/"), body)
	case "proxy.golang.org":
		return w.proxy(u.Path[1:])
	case "raw.githubusercontent.com", "www.cisa.gov":
		list := []m{}
		for i := range 1000 { // PackGO doesn't trust a list that is too short
			list = append(list, m{"cveID": fmt.Sprintf("CVE-1999-%04d", i)})
		}
		for _, v := range w.Vulns {
			if v.KEV {
				list = append(list, m{"cveID": v.cve()})
			}
		}
		return m{"vulnerabilities": list}
	case "api.first.org":
		list := []m{}
		for _, id := range strings.Split(u.Query().Get("cve"), ",") {
			for _, v := range w.Vulns {
				if v.cve() == id && v.EPSS > 0 {
					list = append(list, m{"cve": id, "epss": fmt.Sprint(v.EPSS), "percentile": "0.99"})
				}
			}
		}
		return m{"data": list}
	}
	return nil
}

func cutLast(p string) (before, last string, ok bool) {
	i := strings.LastIndexByte(p, '/')
	if i < 0 {
		return "", p, false
	}
	return p[:i], p[i+1:], true
}

func (v Vuln) cve() string {
	for _, id := range append([]string{v.ID}, v.Aliases...) {
		if strings.HasPrefix(id, "CVE-") {
			return id
		}
	}
	return ""
}

func (w *World) newest(name string) string {
	if v := w.Latest[name]; v != "" {
		return v
	}
	best := ""
	for v := range w.NPM[name] {
		if x, ok := semver.Parse(v); ok && len(x.Pre) == 0 {
			if c, _ := semver.Compare(v, best); best == "" || c > 0 {
				best = v
			}
		}
	}
	return best
}

func (w *World) npm(name, version string, v Version) any {
	a := m{"name": name, "version": version, "license": v.License, "dependencies": v.Deps, "dist": m{"integrity": v.integrity(name, version)}}
	if v.License == "" {
		a["license"] = "MIT"
	}
	if v.Deprecated != "" {
		a["deprecated"] = v.Deprecated
	}
	if v.Install != "" {
		a["scripts"] = m{"postinstall": v.Install}
	}
	if v.Repo != "" {
		a["repository"] = m{"type": "git", "url": "git+https://" + v.Repo + ".git"}
	}
	if v.Provenance {
		a["_npmUser"] = m{"trustedPublisher": m{"id": "github"}}
	}
	bins := m{}
	for _, b := range v.Bin {
		bins[b] = "cli.js"
	}
	if len(bins) > 0 {
		a["bin"] = bins
	}
	peers := m{}
	for p, rng := range v.Peers {
		peers[p] = rng
	}
	a["peerDependencies"] = peers
	return a
}

func (v Version) integrity(name, version string) string {
	if v.Integrity != "" {
		return v.Integrity
	}
	return Integrity(name, version)
}

type key struct{ System, Name, Version string }

func (w *World) depsDev(p string, body []byte) any {
	switch {
	case p == "versionbatch":
		var q struct {
			Requests []struct{ VersionKey key }
		}
		_ = json.Unmarshal(body, &q)
		list := []m{}
		for _, r := range q.Requests {
			list = append(list, w.info(r.VersionKey))
		}
		return m{"responses": list}
	case p == "projectbatch":
		var q struct {
			Requests []struct{ ProjectKey struct{ ID string } }
		}
		_ = json.Unmarshal(body, &q)
		list := []m{}
		for _, r := range q.Requests {
			x, ok := w.Repos[r.ProjectKey.ID]
			if !ok {
				list = append(list, m{})
				continue
			}
			check := m{"name": "Maintained", "score": 10, "reason": "30 commit(s) in the last 90 days"}
			if x.Archived {
				check["score"], check["reason"] = 0, "project is archived"
			} else if x.Quiet {
				check["score"], check["reason"] = 0, "0 commit(s) and 0 issue activity found in the last 90 days"
			}
			list = append(list, m{"project": m{"starsCount": 5, "scorecard": m{"date": date("2026-12-01"), "checks": []m{check}}}})
		}
		return m{"responses": list}
	case strings.HasPrefix(p, "systems/"):
		parts := strings.Split(p, "/")
		if len(parts) < 4 {
			return nil
		}
		name, _ := url.PathUnescape(parts[3])
		if len(parts) == 4 {
			return w.releases(parts[1], name)
		}
		version, ok := strings.CutSuffix(parts[5], ":dependencies")
		if version, _ = url.PathUnescape(version); ok {
			return w.tree(name, version)
		}
	}
	return nil
}

func (w *World) info(k key) m {
	v := m{"versionKey": k}
	repo := ""
	if k.System == "GO" {
		x, ok := w.Go[k.Name][k.Version]
		if !ok {
			return m{}
		}
		repo = x.Repo
		v["publishedAt"], v["licenses"] = date(x.Published), []string{orMIT(x.License)}
	} else {
		x, ok := w.NPM[k.Name][k.Version]
		if !ok || w.Fresh[k.Name+"@"+k.Version] {
			return m{}
		}
		repo = x.Repo
		v["publishedAt"], v["licenses"] = date(x.Published), []string{orMIT(x.License)}
		v["isDeprecated"], v["deprecatedReason"] = x.Deprecated != "", x.Deprecated
	}
	if repo != "" {
		v["relatedProjects"] = []m{{"projectKey": m{"id": repo}, "relationType": "SOURCE_REPO"}}
	}
	return m{"version": v}
}

func orMIT(s string) string {
	if s == "" {
		return "MIT"
	}
	return s
}

func (w *World) releases(system, name string) any {
	list := []m{}
	if system == "go" {
		for v, x := range w.Go[name] {
			list = append(list, m{"versionKey": m{"version": v}, "publishedAt": date(x.Published)})
		}
	} else {
		for v, x := range w.NPM[name] {
			list = append(list, m{"versionKey": m{"version": v}, "publishedAt": date(x.Published), "isDeprecated": x.Deprecated != ""})
		}
	}
	if len(list) == 0 {
		return nil
	}
	return m{"versions": list}
}

// resolve picks the highest version in a range.
func (w *World) resolve(name, rng string) string {
	best := ""
	for v := range w.NPM[name] {
		if ok, _ := semver.Satisfies(v, rng); ok {
			if c, _ := semver.Compare(v, best); best == "" || c > 0 {
				best = v
			}
		}
	}
	return best
}

func (w *World) tree(name, version string) any {
	if _, ok := w.NPM[name][version]; !ok {
		return nil
	}
	seen := map[string]bool{}
	nodes := []m{}
	var walk func(name, version string)
	walk = func(name, version string) {
		if id := name + "@" + version; version == "" || seen[id] {
			return
		} else {
			seen[id] = true
		}
		nodes = append(nodes, m{"versionKey": m{"name": name, "version": version}})
		for d, rng := range w.NPM[name][version].Deps {
			walk(d, w.resolve(d, rng))
		}
	}
	walk(name, version)
	return m{"nodes": nodes}
}

func (w *World) osv(p string, body []byte) any {
	if id, ok := strings.CutPrefix(p, "vulns/"); ok {
		for _, v := range w.Vulns {
			if v.ID == id {
				return v.record()
			}
		}
		return nil
	}
	var q struct {
		Package struct{ Name, Ecosystem string }
		Queries []struct {
			Package struct{ Name, Ecosystem string }
			Version string
		}
	}
	_ = json.Unmarshal(body, &q)
	if p == "query" { // all about a package
		list := []any{}
		for _, v := range w.Vulns {
			if v.Package == q.Package.Name && v.Go == (q.Package.Ecosystem == "Go") {
				list = append(list, v.record())
			}
		}
		return m{"vulns": list}
	}
	list := []m{}
	for _, x := range q.Queries {
		hits := []m{}
		for _, v := range w.Vulns {
			if v.Package == x.Package.Name && v.Go == (x.Package.Ecosystem == "Go") && v.hits(x.Version) {
				hits = append(hits, m{"id": v.ID, "modified": "2026-01-01T00:00:00Z"})
			}
		}
		list = append(list, m{"vulns": hits})
	}
	return m{"results": list}
}

func (v Vuln) hits(version string) bool {
	if v.Introduced != "" {
		if c, _ := semver.Compare(version, v.Introduced); c < 0 {
			return false
		}
	}
	c, _ := semver.Compare(version, v.Fixed)
	return v.Fixed == "" || c < 0
}

func (v Vuln) record() any {
	eco := "npm"
	if v.Go {
		eco = "Go"
	}
	events := []m{{"introduced": "0"}}
	if v.Introduced != "" {
		events[0]["introduced"] = v.Introduced
	}
	if v.Fixed != "" {
		events = append(events, m{"fixed": v.Fixed})
	}
	a := m{"package": m{"name": v.Package, "ecosystem": eco}, "ranges": []m{{"type": "SEMVER", "events": events}}}
	if v.Imports != "" {
		a["ecosystem_specific"] = m{"imports": json.RawMessage(v.Imports)}
	}
	return m{"id": v.ID, "summary": v.Summary, "aliases": v.Aliases, "published": date("2025-01-01"), "database_specific": m{"severity": v.Severity}, "affected": []m{a}}
}

func (w *World) proxy(p string) any {
	esc, rest, _ := strings.Cut(p, "/@")
	path, err := module.UnescapePath(esc)
	versions := w.Go[path]
	if err != nil || len(versions) == 0 {
		return nil
	}
	var list []string
	for v := range versions {
		list = append(list, v)
	}
	gosemver.Sort(list)
	switch {
	case rest == "latest":
		v := list[len(list)-1]
		return m{"Version": v, "Time": date(versions[v].Published)}
	case rest == "v/list":
		return strings.Join(list, "\n")
	}
	version, isMod := strings.CutSuffix(strings.TrimPrefix(rest, "v/"), ".mod")
	if x, ok := versions[version]; ok && isMod {
		if x.Mod == "" {
			return "module " + path + "\n"
		}
		return x.Mod
	}
	return nil
}

// Lock writes a package-lock.json. Each entry is "name@version", with " dev"
// or a parent path in front if it is not at the top:
// "a/node_modules/b@1.0.0". The first argument is the root's package.json.
func (w *World) Lock(manifest string, entries ...string) string {
	var root m
	_ = json.Unmarshal([]byte(manifest), &root)
	pkgs := m{"": root}
	for _, e := range entries {
		e, dev := strings.CutSuffix(e, " dev")
		i := strings.LastIndexByte(e, '@')
		at, version := e[:i], e[i+1:]
		name := at[strings.LastIndex(at, "node_modules/")+1:]
		name = strings.TrimPrefix(name, "ode_modules/")
		v := w.NPM[name][version]
		base := name[strings.LastIndexByte(name, '/')+1:]
		x := m{"version": version, "resolved": "https://registry.npmjs.org/" + name + "/-/" + base + "-" + version + ".tgz", "integrity": v.integrity(name, version), "license": orMIT(v.License)}
		if len(v.Deps) > 0 {
			x["dependencies"] = v.Deps
		}
		if v.Install != "" {
			x["hasInstallScript"] = true
		}
		if len(v.Bin) > 0 {
			b := m{}
			for _, n := range v.Bin {
				b[n] = "cli.js"
			}
			x["bin"] = b
		}
		if dev {
			x["dev"] = true
		}
		pkgs["node_modules/"+at] = x
	}
	b, _ := json.MarshalIndent(m{"name": root["name"], "lockfileVersion": 3, "requires": true, "packages": pkgs}, "", "  ")
	return string(b)
}

// Write creates files below a folder.
func Write(t testing.TB, dir string, files map[string]string) string {
	t.Helper()
	for name, text := range files {
		p := filepath.Join(dir, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(text), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

// Leaked returns the questions that contain one of the words.
func (w *World) Leaked(words ...string) []string {
	w.mu.Lock()
	defer w.mu.Unlock()
	var out []string
	for _, q := range w.Asked {
		if slices.ContainsFunc(words, func(s string) bool { return strings.Contains(strings.ToLower(q), strings.ToLower(s)) }) {
			out = append(out, q)
		}
	}
	return out
}
