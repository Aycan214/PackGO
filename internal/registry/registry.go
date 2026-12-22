// Package registry asks the public package services about versions: the npm
// registry, the Go module proxy and Google's deps.dev.
package registry

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"golang.org/x/mod/modfile"
	"golang.org/x/mod/module"
	"golang.org/x/mod/semver"

	"github.com/Aycan214/packgo/internal/httpx"
	"github.com/Aycan214/packgo/internal/inventory"
)

// How long answers are reused. Who has just published a fix or fallen for a
// bad release should see that the same day.
const (
	fresh = 2 * time.Hour
	day   = 24 * time.Hour
)

// Client asks the services.
type Client struct {
	H *httpx.Client
	// Held are packages whose names must not leave the computer, without a
	// version. Whoever asks for one gets ErrHeld, and nothing is sent.
	Held map[Key]bool
}

// ErrHeld says that a package was not looked up because its name is private.
var ErrHeld = errors.New("its name is private")

// ErrNoTree says that deps.dev gave up on what a package brings along.
var ErrNoTree = errors.New("deps.dev could not work out the tree")

func (c *Client) held(eco inventory.Ecosystem, name string) bool {
	return c.Held[Key{Eco: eco, Name: name}]
}

// NPMVersion is what the npm registry says about one version.
type NPMVersion struct {
	Name        string `json:"name"`
	Version     string `json:"version"`
	Integrity   string `json:"integrity,omitempty"`
	Shasum      string `json:"shasum,omitempty"`
	Deprecated  string `json:"deprecated,omitempty"`
	InstallCode string `json:"install,omitempty"` // the install script, "" if none
	// Provenance: published by a CI job the registry verified.
	Provenance    bool     `json:"provenance,omitempty"`
	Bin           []string `json:"bin,omitempty"`
	Peers         []string `json:"peers,omitempty"`
	OptionalPeers []string `json:"optional_peers,omitempty"`
	// PeerRanges are the versions it accepts of both.
	PeerRanges map[string]string `json:"peer_ranges,omitempty"`
	Node       string            `json:"node,omitempty"` // engines.node
	// Deps are its dependencies with their ranges.
	Deps    map[string]string `json:"deps,omitempty"`
	License string            `json:"license,omitempty"`
	Repo    string            `json:"repo,omitempty"` // "github.com/owner/name"
	// Types: it has type declarations of its own.
	Types bool `json:"types,omitempty"`
}

type npmAnswer struct {
	Name       string                             `json:"name"`
	Version    string                             `json:"version"`
	Deprecated any                                `json:"deprecated"`
	Scripts    map[string]any                     `json:"scripts"`
	Bin        json.RawMessage                    `json:"bin"`
	Peers      map[string]any                     `json:"peerDependencies"`
	Deps       map[string]any                     `json:"dependencies"`
	PeersMeta  map[string]struct{ Optional bool } `json:"peerDependenciesMeta"`
	Engines    json.RawMessage                    `json:"engines"`
	License    json.RawMessage                    `json:"license"`
	Repository json.RawMessage                    `json:"repository"`
	Gypfile    any                                `json:"gypfile"`
	Types      any                                `json:"types"`
	Typings    any                                `json:"typings"`
	Dist       struct {
		Integrity    string          `json:"integrity"`
		Shasum       string          `json:"shasum"`
		Attestations json.RawMessage `json:"attestations"`
	} `json:"dist"`
	User struct {
		Trusted json.RawMessage `json:"trustedPublisher"`
	} `json:"_npmUser"`
}

func reduceNPM(data []byte) ([]byte, error) {
	var a npmAnswer
	if err := json.Unmarshal(data, &a); err != nil {
		return nil, err
	}
	v := NPMVersion{Name: a.Name, Version: a.Version, Integrity: a.Dist.Integrity, Shasum: a.Dist.Shasum}
	switch d := a.Deprecated.(type) {
	case string:
		v.Deprecated = strings.TrimSpace(d)
	case bool:
		if d {
			v.Deprecated = "deprecated"
		}
	}
	for _, s := range []string{"preinstall", "install", "postinstall"} {
		if cmd, _ := a.Scripts[s].(string); strings.TrimSpace(cmd) != "" {
			v.InstallCode = s + ": " + cmd
			break
		}
	}
	if g, _ := a.Gypfile.(bool); g && v.InstallCode == "" {
		v.InstallCode = "install: node-gyp rebuild"
	}
	for _, t := range []any{a.Types, a.Typings} {
		if s, _ := t.(string); s != "" {
			v.Types = true
		}
	}
	v.Provenance = len(a.User.Trusted) > 0 && string(a.User.Trusted) != "null" || len(a.Dist.Attestations) > 0 && string(a.Dist.Attestations) != "null"
	v.Bin = binNames(a.Bin, a.Name)
	for p, rng := range a.Peers {
		if r, ok := rng.(string); ok {
			if v.PeerRanges == nil {
				v.PeerRanges = map[string]string{}
			}
			v.PeerRanges[p] = r
		}
		if a.PeersMeta[p].Optional {
			v.OptionalPeers = append(v.OptionalPeers, p)
		} else {
			v.Peers = append(v.Peers, p)
		}
	}
	for name, rng := range a.Deps {
		if r, ok := rng.(string); ok {
			if v.Deps == nil {
				v.Deps = map[string]string{}
			}
			v.Deps[name] = r
		}
	}
	slices.Sort(v.Peers)
	slices.Sort(v.OptionalPeers)
	var engines map[string]any
	if json.Unmarshal(a.Engines, &engines) == nil {
		v.Node, _ = engines["node"].(string)
	}
	v.License = npmLicense(a.License)
	var repo struct{ URL string }
	if json.Unmarshal(a.Repository, &repo) != nil {
		_ = json.Unmarshal(a.Repository, &repo.URL)
	}
	v.Repo = GitHubRepo(repo.URL)
	return json.Marshal(v)
}

// binNames are the commands of a package.
func binNames(raw json.RawMessage, name string) []string {
	var bins map[string]any
	var one string
	if json.Unmarshal(raw, &bins) == nil {
		return slices.Sorted(maps.Keys(bins))
	}
	if json.Unmarshal(raw, &one) == nil && one != "" {
		return []string{name[strings.LastIndexByte(name, '/')+1:]}
	}
	return nil
}

func npmLicense(raw json.RawMessage) string {
	var s string
	if json.Unmarshal(raw, &s) == nil {
		return strings.TrimSpace(s)
	}
	var o struct{ Type string }
	if json.Unmarshal(raw, &o) == nil {
		return strings.TrimSpace(o.Type)
	}
	return ""
}

// GitHubRepo turns a repository address into "github.com/owner/name", "" for
// other hosts.
func GitHubRepo(raw string) string {
	_, rest, ok := strings.Cut(strings.Replace(raw, "github.com:", "github.com/", 1), "github.com/")
	if !ok {
		if rest, ok = strings.CutPrefix(raw, "github:"); !ok {
			return ""
		}
	}
	parts := strings.Split(rest, "/")
	if len(parts) < 2 {
		return ""
	}
	name, _, _ := strings.Cut(parts[1], "#")
	name = strings.TrimSuffix(name, ".git")
	if parts[0] == "" || name == "" {
		return ""
	}
	return strings.ToLower("github.com/" + parts[0] + "/" + name)
}

// npmPath escapes a package name for a registry address.
func npmPath(name string) string {
	return strings.Replace(url.PathEscape(name), "%2F", "%2f", 1)
}

// NPMVersion fetches one version, or a tag such as "latest".
func (c *Client) NPMVersion(ctx context.Context, name, version string) (*NPMVersion, error) {
	if c.held(inventory.NPM, name) {
		return nil, ErrHeld
	}
	if !ValidNPMName(name) || version == "" {
		return nil, httpx.ErrNotFound
	}
	ttl, kind := day, ""
	if version == "latest" { // the registry counts these apart
		ttl, kind = fresh, "newest"
	}
	var v NPMVersion
	err := c.H.GetJSON(ctx, httpx.Request{URL: "https://registry.npmjs.org/" + npmPath(name) + "/" + url.PathEscape(version), Kind: kind, TTL: ttl, Tag: "3", Reduce: reduceNPM}, &v)
	if err != nil {
		return nil, err
	}
	return &v, nil
}

// NPMNewest names the newest version of a package. The registry counts how
// often somebody asks for "latest" and refuses more after a while. The
// document that every install reads says it in its first lines, and that comes
// from a cache near by.
func (c *Client) NPMNewest(ctx context.Context, name string) (string, error) {
	if c.held(inventory.NPM, name) {
		return "", ErrHeld
	}
	if !ValidNPMName(name) {
		return "", httpx.ErrNotFound
	}
	var version string
	err := c.H.GetJSON(ctx, httpx.Request{URL: "https://registry.npmjs.org/" + npmPath(name), TTL: fresh, Tag: "tag1", First: 16 << 10, Accept: "application/vnd.npm.install-v1+json", Reduce: func(data []byte) ([]byte, error) {
		return json.Marshal(firstTag(data))
	}}, &version)
	if err != nil || version != "" {
		return version, err
	}
	v, err := c.NPMVersion(ctx, name, "latest")
	if err != nil {
		return "", err
	}
	return v.Version, nil
}

// firstTag reads "latest" out of the beginning of a package's document, ""
// if it doesn't get that far.
func firstTag(data []byte) string {
	d := json.NewDecoder(bytes.NewReader(data))
	depth, tags := 0, false
	for key := true; ; {
		t, err := d.Token()
		if err != nil {
			return ""
		}
		switch t {
		case json.Delim('{'), json.Delim('['):
			depth++
			key = true
			continue
		case json.Delim('}'), json.Delim(']'):
			if depth--; tags && depth == 1 {
				return "" // there is no such tag
			}
			key = true
			continue
		}
		s, _ := t.(string)
		if !key {
			key = true
			continue
		}
		switch {
		case depth == 1 && s == "versions":
			return ""
		case depth == 1:
			tags = s == "dist-tags"
		case depth == 2 && tags && s == "latest":
			if t, err = d.Token(); err != nil {
				return ""
			}
			s, _ = t.(string)
			return s
		}
		key = false
	}
}

// NPMPackage is what a package manager reads to choose a version.
type NPMPackage struct {
	Tags     map[string]string     `json:"tags"`
	Versions map[string]*NPMChoice `json:"versions"`
}

// NPMChoice is one version of an NPMPackage.
type NPMChoice struct {
	Deps          map[string]string `json:"d,omitempty"`
	Optional      map[string]string `json:"o,omitempty"`
	Peers         map[string]string `json:"p,omitempty"`
	OptionalPeers []string          `json:"q,omitempty"`
	Bin           []string          `json:"b,omitempty"`
	Deprecated    string            `json:"x,omitempty"`
	Integrity     string            `json:"i,omitempty"`
	Scripts       bool              `json:"s,omitempty"`
}

func reducePackage(data []byte) ([]byte, error) {
	var a struct {
		Tags     map[string]string `json:"dist-tags"`
		Versions map[string]struct {
			npmAnswer
			Optional map[string]any `json:"optionalDependencies"`
			Scripts  any            `json:"hasInstallScript"`
		} `json:"versions"`
	}
	if err := json.Unmarshal(data, &a); err != nil {
		return nil, err
	}
	texts := func(m map[string]any) map[string]string {
		out := map[string]string{}
		for k, v := range m {
			if s, ok := v.(string); ok {
				out[k] = s
			}
		}
		return out
	}
	p := NPMPackage{Tags: a.Tags, Versions: make(map[string]*NPMChoice, len(a.Versions))}
	for version, v := range a.Versions {
		c := &NPMChoice{Deps: texts(v.Deps), Optional: texts(v.Optional), Peers: texts(v.Peers), Integrity: v.Dist.Integrity, Bin: binNames(v.Bin, v.Name)}
		for n := range c.Optional {
			delete(c.Deps, n) // the registry lists them twice
		}
		for n := range c.Peers {
			if v.PeersMeta[n].Optional {
				c.OptionalPeers = append(c.OptionalPeers, n)
				delete(c.Peers, n)
			}
		}
		slices.Sort(c.OptionalPeers)
		switch d := v.Deprecated.(type) {
		case string:
			c.Deprecated = strings.TrimSpace(d)
		case bool:
			if d {
				c.Deprecated = "deprecated"
			}
		}
		c.Scripts, _ = v.Scripts.(bool)
		p.Versions[version] = c
	}
	return json.Marshal(p)
}

// NPMPackage fetches all versions of a package, for choosing one.
func (c *Client) NPMPackage(ctx context.Context, name string) (*NPMPackage, error) {
	if c.held(inventory.NPM, name) {
		return nil, ErrHeld
	}
	if !ValidNPMName(name) {
		return nil, httpx.ErrNotFound
	}
	var p NPMPackage
	err := c.H.GetJSON(ctx, httpx.Request{URL: "https://registry.npmjs.org/" + npmPath(name), TTL: fresh, Tag: "p1", Max: 96 << 20, Accept: "application/vnd.npm.install-v1+json", Reduce: reducePackage}, &p)
	if err != nil {
		return nil, err
	}
	return &p, nil
}

// ValidNPMName reports whether npm could ever have a package of this name.
func ValidNPMName(name string) bool {
	if name == "" || len(name) > 214 || strings.ContainsAny(name, " \\?#%:<>|\"'") {
		return false
	}
	scope, rest, scoped := strings.Cut(name, "/")
	if scoped {
		return len(scope) > 1 && scope[0] == '@' && rest != "" && !strings.Contains(rest, "/") && rest != "." && rest != ".."
	}
	return name[0] != '.' && name[0] != '_' && name[0] != '@'
}

// Release is a version and its date.
type Release struct {
	Version    string    `json:"v"`
	Published  time.Time `json:"t"`
	Deprecated bool      `json:"d,omitempty"`
}

func system(eco inventory.Ecosystem) string {
	if eco == inventory.Go {
		return "GO"
	}
	return "NPM"
}

// Releases lists every version deps.dev knows, oldest first.
func (c *Client) Releases(ctx context.Context, eco inventory.Ecosystem, name string) ([]Release, error) {
	if c.held(eco, name) {
		return nil, ErrHeld
	}
	var out []Release
	err := c.H.GetJSON(ctx, httpx.Request{
		URL: "https://api.deps.dev/v3alpha/systems/" + strings.ToLower(system(eco)) + "/packages/" + url.PathEscape(name), TTL: day,
		Reduce: func(data []byte) ([]byte, error) {
			var a struct {
				Versions []struct {
					VersionKey struct{ Version string } `json:"versionKey"`
					Published  time.Time                `json:"publishedAt"`
					Deprecated bool                     `json:"isDeprecated"`
				} `json:"versions"`
			}
			if err := json.Unmarshal(data, &a); err != nil {
				return nil, err
			}
			list := []Release{}
			for _, v := range a.Versions {
				list = append(list, Release{v.VersionKey.Version, v.Published, v.Deprecated})
			}
			slices.SortStableFunc(list, func(a, b Release) int { return a.Published.Compare(b.Published) })
			return json.Marshal(list)
		}}, &out)
	return out, err
}

// Info is what deps.dev knows about one version.
type Info struct {
	Known      bool      `json:"known"`
	Published  time.Time `json:"published"`
	Deprecated string    `json:"deprecated,omitempty"`
	Licenses   []string  `json:"licenses,omitempty"`
	Repo       string    `json:"repo,omitempty"`
}

// Key names one version for Infos.
type Key struct {
	Eco           inventory.Ecosystem
	Name, Version string
}

// batch is the most deps.dev answers in one page.
const batch = 100

// Infos asks for many versions at once.
func (c *Client) Infos(ctx context.Context, keys []Key) (map[Key]Info, error) {
	keys = slices.DeleteFunc(slices.Clone(keys), func(k Key) bool { return c.held(k.Eco, k.Name) })
	slices.SortFunc(keys, func(a, b Key) int {
		return strings.Compare(string(a.Eco)+"\x00"+a.Name+"\x00"+a.Version, string(b.Eco)+"\x00"+b.Name+"\x00"+b.Version)
	})
	keys = slices.Compact(keys)
	chunks := slices.Collect(slices.Chunk(keys, batch))
	parts := make([]map[Key]Info, len(chunks))
	err := httpx.Each(ctx, len(chunks), func(i int) error {
		var err error
		parts[i], err = c.infos(ctx, chunks[i])
		return err
	})
	out := make(map[Key]Info, len(keys))
	for _, p := range parts {
		for k, v := range p {
			out[k] = v
		}
	}
	return out, err
}

type versionKey struct {
	System  string `json:"system"`
	Name    string `json:"name"`
	Version string `json:"version"`
}

func (c *Client) infos(ctx context.Context, keys []Key) (map[Key]Info, error) {
	type request struct {
		VersionKey versionKey `json:"versionKey"`
	}
	var q struct {
		Requests []request `json:"requests"`
	}
	for _, k := range keys {
		q.Requests = append(q.Requests, request{versionKey{system(k.Eco), k.Name, k.Version}})
	}
	body, _ := json.Marshal(q)
	var list []Info
	err := c.H.GetJSON(ctx, httpx.Request{URL: "https://api.deps.dev/v3alpha/versionbatch", Body: body, TTL: day, Max: 64 << 20,
		Reduce: func(data []byte) ([]byte, error) {
			var a struct {
				Responses []struct {
					Version *struct {
						Published  time.Time `json:"publishedAt"`
						Deprecated bool      `json:"isDeprecated"`
						Reason     string    `json:"deprecatedReason"`
						Licenses   []string  `json:"licenses"`
						Links      []struct{ Label, URL string }
						Projects   []struct {
							Key  struct{ ID string } `json:"projectKey"`
							Type string              `json:"relationType"`
						} `json:"relatedProjects"`
					} `json:"version"`
				} `json:"responses"`
			}
			if err := json.Unmarshal(data, &a); err != nil {
				return nil, err
			}
			if len(a.Responses) != len(keys) {
				return nil, fmt.Errorf("%d answers to %d questions", len(a.Responses), len(keys))
			}
			out := make([]Info, len(keys))
			for i, r := range a.Responses {
				if r.Version == nil {
					continue
				}
				v := Info{Known: true, Published: r.Version.Published, Licenses: r.Version.Licenses}
				if r.Version.Deprecated {
					v.Deprecated = strings.TrimSpace(r.Version.Reason)
					if v.Deprecated == "" {
						v.Deprecated = "deprecated"
					}
				}
				for _, p := range r.Version.Projects {
					if p.Type == "SOURCE_REPO" {
						v.Repo = p.Key.ID
						break
					}
				}
				out[i] = v
			}
			return json.Marshal(out)
		}}, &list)
	if err != nil {
		return nil, err
	}
	out := make(map[Key]Info, len(keys))
	for i, k := range keys {
		if i < len(list) {
			out[k] = list[i]
		}
	}
	return out, nil
}

// Tree returns every version that a fresh install of one npm package brings
// today, itself included, by name.
func (c *Client) Tree(ctx context.Context, name, version string) (map[string][]string, error) {
	if c.held(inventory.NPM, name) {
		return nil, ErrHeld
	}
	var out map[string][]string
	err := c.H.GetJSON(ctx, httpx.Request{
		URL: "https://api.deps.dev/v3alpha/systems/npm/packages/" + url.PathEscape(name) + "/versions/" + url.PathEscape(version) + ":dependencies", TTL: day,
		Reduce: func(data []byte) ([]byte, error) {
			var a struct {
				Nodes []struct {
					VersionKey struct{ Name, Version string } `json:"versionKey"`
				} `json:"nodes"`
				Error string `json:"error"`
			}
			if err := json.Unmarshal(data, &a); err != nil {
				return nil, err
			}
			if a.Error != "" || len(a.Nodes) == 0 {
				return nil, ErrNoTree
			}
			tree := map[string][]string{}
			for _, n := range a.Nodes {
				if k := n.VersionKey; !slices.Contains(tree[k.Name], k.Version) {
					tree[k.Name] = append(tree[k.Name], k.Version)
				}
			}
			return json.Marshal(tree)
		}}, &out)
	return out, err
}

// Repo is the state of a source repository, from the OpenSSF Scorecard data
// in deps.dev.
type Repo struct {
	Known bool `json:"known"`
	// Archived: nobody can change it any more.
	Archived bool `json:"archived,omitempty"`
	// Quiet: no commit or answer to an issue in the last 90 days.
	Quiet bool      `json:"quiet,omitempty"`
	Seen  time.Time `json:"seen"`
	Stars int       `json:"stars,omitempty"`
}

// Repos asks for many repositories at once.
func (c *Client) Repos(ctx context.Context, ids []string) (map[string]Repo, error) {
	ids = slices.Clone(ids)
	slices.Sort(ids)
	ids = slices.Compact(ids)
	out := map[string]Repo{}
	for chunk := range slices.Chunk(ids, batch) {
		type request struct {
			Key struct {
				ID string `json:"id"`
			} `json:"projectKey"`
		}
		var q struct {
			Requests []request `json:"requests"`
		}
		for _, id := range chunk {
			var r request
			r.Key.ID = id
			q.Requests = append(q.Requests, r)
		}
		body, _ := json.Marshal(q)
		var list []Repo
		err := c.H.GetJSON(ctx, httpx.Request{URL: "https://api.deps.dev/v3alpha/projectbatch", Body: body, TTL: 7 * day, Max: 64 << 20,
			Reduce: func(data []byte) ([]byte, error) {
				var a struct {
					Responses []struct {
						Project *struct {
							Stars     int `json:"starsCount"`
							Scorecard *struct {
								Date   time.Time
								Checks []struct {
									Name, Reason string
									Score        int
								}
							}
						}
					}
				}
				if err := json.Unmarshal(data, &a); err != nil {
					return nil, err
				}
				if len(a.Responses) != len(chunk) {
					return nil, fmt.Errorf("%d answers to %d questions", len(a.Responses), len(chunk))
				}
				list := make([]Repo, len(chunk))
				for i, r := range a.Responses {
					if r.Project == nil || r.Project.Scorecard == nil {
						continue
					}
					for _, check := range r.Project.Scorecard.Checks {
						if check.Name == "Maintained" && check.Score >= 0 {
							list[i] = Repo{Known: true, Archived: strings.Contains(check.Reason, "archived"), Quiet: check.Score == 0, Seen: r.Project.Scorecard.Date, Stars: r.Project.Stars}
						}
					}
				}
				return json.Marshal(list)
			}}, &list)
		if err != nil {
			return out, err
		}
		for i, id := range chunk {
			if i < len(list) {
				out[id] = list[i]
			}
		}
	}
	return out, nil
}

// Downloads returns last week's downloads of an npm package.
func (c *Client) Downloads(ctx context.Context, name string) (int, error) {
	if c.held(inventory.NPM, name) {
		return 0, ErrHeld
	}
	var a struct{ Downloads int }
	err := c.H.GetJSON(ctx, httpx.Request{URL: "https://api.npmjs.org/downloads/point/last-week/" + url.PathEscape(name), TTL: 7 * day}, &a)
	return a.Downloads, err
}

// GoModule is what the module proxy says about the newest version.
type GoModule struct {
	Latest     string    `json:"latest"`
	Published  time.Time `json:"published"`
	Deprecated string    `json:"deprecated,omitempty"`
	Retracted  []Retract `json:"retracted,omitempty"`
}

// Retract is a range of versions the author withdrew.
type Retract struct {
	Low    string `json:"low"`
	High   string `json:"high"`
	Reason string `json:"reason,omitempty"`
}

const proxy = "https://proxy.golang.org/"

// GoModule fetches the newest version of a module and what its go.mod says
// about older ones.
func (c *Client) GoModule(ctx context.Context, path string) (*GoModule, error) {
	if c.held(inventory.Go, path) {
		return nil, ErrHeld
	}
	esc, err := module.EscapePath(path)
	if err != nil {
		return nil, httpx.ErrNotFound
	}
	var info struct {
		Version string
		Time    time.Time
	}
	if err := c.H.GetJSON(ctx, httpx.Request{URL: proxy + esc + "/@latest", TTL: fresh}, &info); err != nil {
		return nil, err
	}
	out := &GoModule{Latest: info.Version, Published: info.Time}
	// A newest version that was itself retracted is not what @latest names,
	// but its go.mod is where the retraction stands.
	newest := info.Version
	if list, err := c.H.Do(ctx, httpx.Request{URL: proxy + esc + "/@v/list", TTL: fresh}); err == nil {
		for v := range strings.FieldsSeq(string(list)) {
			if semver.IsValid(v) && semver.Prerelease(v) == "" && semver.Compare(v, newest) > 0 {
				newest = v
			}
		}
	} else if !errors.Is(err, httpx.ErrNotFound) {
		return nil, err
	}
	v, err := module.EscapeVersion(newest)
	if err != nil {
		return out, nil
	}
	data, err := c.H.Do(ctx, httpx.Request{URL: proxy + esc + "/@v/" + v + ".mod", TTL: 30 * day, Max: 4 << 20})
	if errors.Is(err, httpx.ErrNotFound) {
		return out, nil
	} else if err != nil {
		return nil, err
	}
	f, err := modfile.ParseLax("go.mod", data, nil)
	if err != nil {
		return out, nil
	}
	for _, r := range f.Retract {
		out.Retracted = append(out.Retracted, Retract{r.Low, r.High, strings.TrimSpace(r.Rationale)})
	}
	if f.Module != nil {
		out.Deprecated = strings.TrimSpace(f.Module.Deprecated)
	}
	return out, nil
}

// GoMod fetches the go.mod of a version, which never changes.
func (c *Client) GoMod(ctx context.Context, m module.Version) ([]byte, error) {
	if c.held(inventory.Go, m.Path) {
		return nil, ErrHeld
	}
	p, err := module.EscapePath(m.Path)
	if err != nil {
		return nil, httpx.ErrNotFound
	}
	v, err := module.EscapeVersion(m.Version)
	if err != nil {
		return nil, httpx.ErrNotFound
	}
	return c.H.Do(ctx, httpx.Request{URL: proxy + p + "/@v/" + v + ".mod", TTL: 365 * day, Max: 4 << 20})
}

// GoNextMajor finds the newest major version of a module, which has a path of
// its own. It returns "" if there is no newer one.
func (c *Client) GoNextMajor(ctx context.Context, path string) (newPath, version string, err error) {
	if c.held(inventory.Go, path) {
		return "", "", ErrHeld
	}
	prefix, major, ok := module.SplitPathVersion(path)
	if !ok || strings.HasPrefix(path, "gopkg.in/") {
		return "", "", nil
	}
	n := 1
	if major != "" {
		if _, err := fmt.Sscanf(major, "/v%d", &n); err != nil {
			return "", "", nil
		}
	}
	for n++; n < 200; n++ {
		p := fmt.Sprintf("%s/v%d", prefix, n)
		esc, err := module.EscapePath(p)
		if err != nil {
			break
		}
		var info struct{ Version string }
		err = c.H.GetJSON(ctx, httpx.Request{URL: proxy + esc + "/@latest", TTL: 7 * day}, &info)
		if errors.Is(err, httpx.ErrNotFound) {
			break
		} else if err != nil {
			return "", "", err
		}
		if semver.Prerelease(info.Version) != "" {
			break
		}
		newPath, version = p, info.Version
	}
	return newPath, version, nil
}

// GoPrivate returns the user's own patterns of private modules, from the
// same settings the go command uses.
func GoPrivate() []string {
	env := map[string]string{}
	if dir, err := os.UserConfigDir(); err == nil {
		if data, err := os.ReadFile(filepath.Join(dir, "go", "env")); err == nil {
			for line := range strings.Lines(string(data)) {
				if k, v, ok := strings.Cut(strings.TrimSpace(line), "="); ok {
					env[k] = v
				}
			}
		}
	}
	var out []string
	for _, k := range []string{"GOPRIVATE", "GONOPROXY", "GONOSUMDB"} {
		v := os.Getenv(k)
		if v == "" {
			v = env[k]
		}
		for _, p := range strings.Split(v, ",") {
			if p = strings.TrimSpace(p); p != "" && !slices.Contains(out, p) {
				out = append(out, p)
			}
		}
	}
	return out
}

// MatchGoPrivate reports whether a module path matches one of the patterns.
func MatchGoPrivate(patterns []string, path string) bool {
	return module.MatchPrefixPatterns(strings.Join(patterns, ","), path)
}
