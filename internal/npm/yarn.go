package npm

import (
	"errors"
	"fmt"
	"net/url"
	"strconv"
	"strings"

	"go.yaml.in/yaml/v3"

	"github.com/Aycan214/packgo/internal/inventory"
)

func (b *builder) yarn(data []byte, manifests []*inventory.Manifest) error {
	if strings.Contains(string(data), "\n__metadata:") || strings.HasPrefix(string(data), "__metadata:") {
		return b.berry(data, manifests)
	}
	b.lock.Format = "1"
	return b.classic(string(data), manifests)
}

type yarnEntry struct {
	pkg  *inventory.Package
	deps []inventory.Edge
}

// classic reads the format of Yarn 1: blocks of `key value` lines, indented
// by two spaces per level.
func (b *builder) classic(src string, manifests []*inventory.Manifest) error {
	byPattern := map[string]*inventory.Package{}
	var entries []yarnEntry
	var cur struct {
		patterns           []string
		line               int
		version, res, intg string
		deps               []inventory.Edge
	}
	flush := func() error {
		if cur.patterns == nil {
			return nil
		}
		if cur.version == "" {
			return fmt.Errorf("line %d: %s has no version", cur.line, cur.patterns[0])
		}
		name, rng := splitID(cur.patterns[0])
		if real, ok := strings.CutPrefix(rng, "npm:"); ok {
			if n, _ := splitID(real); n != "" && !startsLikeRange(n) {
				name = n
			}
		}
		res, hash, _ := strings.Cut(cur.res, "#")
		p := &inventory.Package{Name: name, Version: cur.version, Resolved: res, Integrity: cur.intg, Line: cur.line, Key: cur.patterns[0]}
		p.Source = sourceOf(cur.res)
		if _, src := Classify(name, rng); src == inventory.FromPath || src == inventory.FromGit {
			p.Source = src
		}
		if p.Source == inventory.FromGit {
			p.Resolved = cur.res
		} else if p.Integrity == "" && len(hash) == 40 {
			p.Integrity = "sha1hex-" + hash
		}
		if p.Source != inventory.FromPath {
			p = b.add(p)
			entries = append(entries, yarnEntry{p, cur.deps})
			for _, pat := range cur.patterns {
				byPattern[pat] = p
			}
		}
		cur.patterns, cur.version, cur.res, cur.intg, cur.deps = nil, "", "", "", nil
		return nil
	}
	group := ""
	seen := false
	for i, raw := range strings.Split(src, "\n") {
		line := strings.TrimRight(raw, " \r")
		text := strings.TrimLeft(line, " ")
		if text == "" || text[0] == '#' {
			seen = seen || strings.Contains(line, "yarn lockfile v1")
			continue
		}
		indent := len(line) - len(text)
		switch {
		case indent == 0:
			if err := flush(); err != nil {
				return err
			}
			if !strings.HasSuffix(text, ":") {
				return fmt.Errorf("line %d: expected an entry ending with \":\"", i+1)
			}
			cur.line, group = i+1, ""
			for _, p := range splitPatterns(strings.TrimSuffix(text, ":")) {
				cur.patterns = append(cur.patterns, unquote(p))
			}
			if len(cur.patterns) == 0 {
				return fmt.Errorf("line %d: entry without a name", i+1)
			}
			seen = true
		case cur.patterns == nil:
			return fmt.Errorf("line %d: unexpected indentation", i+1)
		case indent == 2:
			key, value := keyValue(text)
			group = ""
			switch {
			case strings.HasSuffix(text, ":") && value == "":
				group = strings.TrimSuffix(key, ":")
			case key == "version":
				cur.version = value
			case key == "resolved":
				cur.res = value
			case key == "integrity":
				cur.intg = value
			}
		case indent == 4 && (group == "dependencies" || group == "optionalDependencies"):
			key, value := keyValue(text)
			cur.deps = append(cur.deps, inventory.Edge{Name: key, Range: value, Optional: group == "optionalDependencies"})
		}
	}
	if err := flush(); err != nil {
		return err
	}
	if !seen && strings.TrimSpace(src) != "" {
		return errors.New("this is not a yarn.lock")
	}
	forced := map[string][]string{}
	for _, m := range manifests {
		for _, o := range m.NPM.Overrides {
			forced[o.Name] = append(forced[o.Name], o.Range)
		}
	}
	for _, e := range entries {
		for _, d := range e.deps {
			d.To = byPattern[d.Name+"@"+d.Range]
			for _, r := range forced[d.Name] { // "resolutions" in package.json
				if d.To == nil {
					d.To = byPattern[d.Name+"@"+r]
				}
			}
			addEdge(e.pkg, d)
		}
	}
	for _, m := range manifests {
		imp := map[string]inventory.Resolution{}
		for _, d := range m.Deps {
			if p := byPattern[d.Name+"@"+d.Range]; p != nil {
				imp[d.Name] = inventory.Resolution{Range: d.Range, Package: p}
			} else if d.Range == "" && byPattern[d.Name+"@*"] != nil {
				imp[d.Name] = inventory.Resolution{Package: byPattern[d.Name+"@*"]}
			}
		}
		b.lock.Importers[m.Dir] = imp
	}
	return nil
}

// splitPatterns splits `"a@1", a@2` at commas that are not in quotes.
func splitPatterns(s string) []string {
	var out []string
	quoted, start := false, 0
	for i := 0; i < len(s); i++ {
		switch {
		case s[i] == '"':
			quoted = !quoted
		case s[i] == ',' && !quoted:
			out = append(out, strings.TrimSpace(s[start:i]))
			start = i + 1
		}
	}
	if last := strings.TrimSpace(s[start:]); last != "" {
		out = append(out, last)
	}
	return out
}

func keyValue(s string) (key, value string) {
	if strings.HasPrefix(s, `"`) {
		if i := strings.IndexByte(s[1:], '"'); i >= 0 {
			return s[1 : i+1], unquote(strings.TrimSpace(s[i+2:]))
		}
	}
	key, value, _ = strings.Cut(s, " ")
	return key, unquote(strings.TrimSpace(value))
}

func unquote(s string) string {
	if len(s) >= 2 && s[0] == '"' && s[len(s)-1] == '"' {
		if u, err := strconv.Unquote(s); err == nil {
			return u
		}
		return s[1 : len(s)-1]
	}
	return s
}

// yamlDocs reads all documents of a YAML file; pnpm 11 writes two.
func yamlDocs(data []byte) ([]*yaml.Node, error) {
	dec := yaml.NewDecoder(strings.NewReader(string(data)))
	var out []*yaml.Node
	for {
		var doc yaml.Node
		err := dec.Decode(&doc)
		if err != nil {
			if err.Error() == "EOF" {
				return out, nil
			}
			return nil, err
		}
		if len(doc.Content) > 0 {
			out = append(out, doc.Content[0])
		}
	}
}

type yamlMember struct {
	key   string
	line  int
	value *yaml.Node
}

func yamlEntries(n *yaml.Node) []yamlMember {
	n = deref(n)
	if n == nil || n.Kind != yaml.MappingNode {
		return nil
	}
	out := make([]yamlMember, 0, len(n.Content)/2)
	for i := 0; i+1 < len(n.Content); i += 2 {
		out = append(out, yamlMember{n.Content[i].Value, n.Content[i].Line, n.Content[i+1]})
	}
	return out
}

func deref(n *yaml.Node) *yaml.Node {
	if n != nil && n.Kind == yaml.AliasNode {
		return n.Alias
	}
	return n
}

func yamlGet(n *yaml.Node, key string) *yaml.Node {
	n = deref(n)
	if n == nil || n.Kind != yaml.MappingNode {
		return nil
	}
	for i := 0; i+1 < len(n.Content); i += 2 {
		if n.Content[i].Value == key {
			return deref(n.Content[i+1])
		}
	}
	return nil
}

func yamlText(n *yaml.Node) string {
	if n == nil || n.Kind != yaml.ScalarNode || n.Tag == "!!null" {
		return ""
	}
	return n.Value
}

// berry reads the YAML format of Yarn 2 and later.
func (b *builder) berry(data []byte, manifests []*inventory.Manifest) error {
	docs, err := yamlDocs(data)
	if err != nil {
		return err
	}
	if len(docs) == 0 {
		return errors.New("the file is empty")
	}
	root := docs[0]
	b.lock.Format = "berry " + yamlText(yamlGet(yamlGet(root, "__metadata"), "version"))
	byDescriptor := map[string]*inventory.Package{}
	byName := map[string][]*inventory.Package{}
	local := map[string]string{}
	var entries []yarnEntry
	for _, m := range yamlEntries(root) {
		if m.key == "__metadata" {
			continue
		}
		descriptors := strings.Split(m.key, ", ")
		name, ref := splitID(yamlText(yamlGet(m.value, "resolution")))
		if name == "" {
			b.odd = append(b.odd, fmt.Errorf("line %d: %s has no resolution", m.line, m.key))
			continue
		}
		proto, rest, _ := strings.Cut(ref, ":")
		if proto == "workspace" {
			for _, d := range descriptors {
				local[d] = rest
			}
			continue
		}
		p := &inventory.Package{Name: name, Version: yamlText(yamlGet(m.value, "version")), Line: m.line, Key: m.key}
		switch proto {
		case "npm":
			p.Source = inventory.FromRegistry
			// A private registry stands in the reference: npm:1.0.0::__archiveUrl=…
			if _, q, ok := strings.Cut(rest, "::"); ok {
				if v, err := url.ParseQuery(q); err == nil && v.Get("__archiveUrl") != "" {
					p.Resolved = v.Get("__archiveUrl")
				}
			}
		case "patch":
			// patch:name@npm%3A1.0.0#file: the patched package can have
			// another name than the one it is installed as.
			p.Source = inventory.FromRegistry
			if inner, _ := splitID(rest); inner != "" && inner != rest {
				p.Name = inner
			}
		case "file", "link", "portal":
			for _, d := range descriptors {
				local[d] = rest
			}
			continue
		default:
			p.Source, p.Resolved = inventory.FromURL, ref
			if s := sourceOf(ref); s != inventory.FromRegistry {
				p.Source = s
			}
		}
		if p.Version == "" {
			b.odd = append(b.odd, fmt.Errorf("line %d: %s has no version", m.line, m.key))
			continue
		}
		for _, e := range yamlEntries(yamlGet(m.value, "bin")) {
			p.Bin = append(p.Bin, e.key)
		}
		meta := yamlGet(m.value, "peerDependenciesMeta")
		for _, e := range yamlEntries(yamlGet(m.value, "peerDependencies")) {
			if yamlText(yamlGet(yamlGet(meta, e.key), "optional")) == "true" {
				p.OptionalPeers = append(p.OptionalPeers, e.key)
			} else {
				p.Peers = append(p.Peers, e.key)
			}
		}
		p = b.add(p)
		var deps []inventory.Edge
		optional := yamlGet(m.value, "dependenciesMeta")
		for _, e := range yamlEntries(yamlGet(m.value, "dependencies")) {
			deps = append(deps, inventory.Edge{Name: e.key, Range: yamlText(e.value), Optional: yamlText(yamlGet(yamlGet(optional, e.key), "optional")) == "true"})
		}
		entries = append(entries, yarnEntry{p, deps})
		for _, d := range descriptors {
			byDescriptor[d] = p
		}
		dn, _ := splitID(descriptors[0])
		byName[dn] = append(byName[dn], p)
	}
	forced := map[string][]string{}
	for _, m := range manifests {
		for _, o := range m.NPM.Overrides {
			forced[o.Name] = append(forced[o.Name], o.Range)
		}
	}
	// find looks a range up. "resolutions" in package.json can replace it.
	find := func(name, rng string) (*inventory.Package, string) {
		for _, d := range []string{name + "@" + rng, name + "@npm:" + rng} {
			if p := byDescriptor[d]; p != nil {
				return p, ""
			}
			if f, ok := local[d]; ok {
				return nil, "link:" + f
			}
		}
		for _, o := range forced[name] {
			for _, d := range []string{name + "@" + o, name + "@npm:" + o} {
				if p := byDescriptor[d]; p != nil {
					return p, ""
				}
			}
		}
		if l := byName[name]; len(l) == 1 {
			return l[0], ""
		} else if len(l) == 0 {
			for d, f := range local { // a resolution can point to a folder
				if n, _ := splitID(d); n == name {
					return nil, "link:" + f
				}
			}
		}
		return nil, ""
	}
	for _, e := range entries {
		for _, d := range e.deps {
			d.To, _ = find(d.Name, d.Range)
			d.Range = strings.TrimPrefix(d.Range, "npm:")
			addEdge(e.pkg, d)
		}
	}
	for _, m := range manifests {
		imp := map[string]inventory.Resolution{}
		for _, d := range m.Deps {
			if p, link := find(d.Name, d.Range); p != nil || link != "" {
				imp[d.Name] = inventory.Resolution{Range: d.Range, Package: p, Version: link}
			}
		}
		b.lock.Importers[m.Dir] = imp
	}
	return nil
}
