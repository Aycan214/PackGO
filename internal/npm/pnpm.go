package npm

import (
	"errors"
	"fmt"
	"strings"

	"go.yaml.in/yaml/v3"

	"github.com/Aycan214/packgo/internal/inventory"
)

// pnpm reads pnpm-lock.yaml, format 5.0 to 9.0. pnpm 11 puts the packages of
// pnpm itself into a first document; the project is in the last one.
func (b *builder) pnpm(data []byte) error {
	docs, err := yamlDocs(data)
	if err != nil {
		return err
	}
	if len(docs) == 0 {
		return errors.New("the file is empty")
	}
	root := docs[len(docs)-1]
	b.lock.Format = yamlText(yamlGet(root, "lockfileVersion"))
	if b.lock.Format == "" {
		return errors.New("it has no lockfileVersion")
	}
	byKey := map[string]*inventory.Package{}
	pkgs := yamlGet(root, "packages")
	for _, m := range yamlEntries(pkgs) {
		p, err := b.pnpmPackage(m)
		if err != nil {
			b.odd = append(b.odd, err)
			continue
		}
		if p != nil {
			byKey[normalizeKey(m.key)] = p
		}
	}
	// ref resolves what a dependency was locked to: "1.0.0(react@18.0.0)",
	// "1.0.0_react@17", "/other/1.0.0" for an alias, or a whole key.
	ref := func(name, v string) *inventory.Package {
		v = normalizeKey(v)
		for _, key := range []string{name + "@" + v, v} {
			if p := byKey[key]; p != nil {
				return p
			}
		}
		return nil
	}
	edges := func(p *inventory.Package, n *yaml.Node) {
		for _, g := range []string{"dependencies", "optionalDependencies"} {
			for _, d := range yamlEntries(yamlGet(n, g)) {
				v := yamlText(d.value)
				if strings.HasPrefix(v, "link:") {
					continue
				}
				addEdge(p, inventory.Edge{Name: d.key, Range: stripPeers(v), Optional: g == "optionalDependencies", To: ref(d.key, v)})
			}
		}
	}
	for _, m := range yamlEntries(pkgs) {
		if p := byKey[normalizeKey(m.key)]; p != nil {
			edges(p, m.value)
		}
	}
	for _, m := range yamlEntries(yamlGet(root, "snapshots")) { // format 9
		if p := byKey[normalizeKey(m.key)]; p != nil {
			edges(p, m.value)
		}
	}
	importer := func(dir string, n *yaml.Node) {
		if dir == "." {
			dir = ""
		}
		specs := yamlGet(n, "specifiers")
		imp := map[string]inventory.Resolution{}
		for _, g := range []string{"devDependencies", "optionalDependencies", "dependencies"} {
			for _, d := range yamlEntries(yamlGet(n, g)) {
				v, rng := yamlText(d.value), yamlText(yamlGet(specs, d.key))
				if d.value.Kind == yaml.MappingNode {
					v, rng = yamlText(yamlGet(d.value, "version")), yamlText(yamlGet(d.value, "specifier"))
				}
				r := inventory.Resolution{Range: rng, Package: ref(d.key, v)}
				if strings.HasPrefix(v, "link:") || strings.HasPrefix(v, "file:") {
					r.Version = v
				}
				imp[d.key] = r
			}
		}
		b.lock.Importers[dir] = imp
	}
	if imps := yamlGet(root, "importers"); imps != nil {
		for _, m := range yamlEntries(imps) {
			importer(m.key, m.value)
		}
	} else {
		importer("", root)
	}
	return nil
}

func (b *builder) pnpmPackage(m yamlMember) (*inventory.Package, error) {
	res := yamlGet(m.value, "resolution")
	if yamlGet(res, "directory") != nil {
		return nil, nil // a folder of the project, "" for the project itself
	}
	if t := yamlText(yamlGet(res, "type")); t == "variations" || t == "binary" {
		return nil, nil // Node.js, Deno or Bun, which pnpm installs too
	}
	name, version := yamlText(yamlGet(m.value, "name")), yamlText(yamlGet(m.value, "version"))
	keyName, keyVersion := splitID(normalizeKey(m.key))
	if name == "" {
		name = keyName
	}
	if version == "" {
		version = keyVersion
	}
	if name == "" || version == "" {
		return nil, fmt.Errorf("line %d: can't read the package key %q", m.line, m.key)
	}
	p := &inventory.Package{Name: name, Version: version, Line: m.line, Key: m.key, Integrity: yamlText(yamlGet(res, "integrity")),
		Resolved: yamlText(yamlGet(res, "tarball")), Deprecated: yamlText(yamlGet(m.value, "deprecated"))}
	p.Source = sourceOf(p.Resolved)
	if strings.HasPrefix(keyVersion, "https://") {
		// "zod4@https://registry.npmjs.org/zod/-/zod-4.4.3.tgz" is zod.
		if real := tarballName(p.Resolved); real != "" {
			p.Name = real
		}
	}
	if strings.HasPrefix(p.Resolved, "file:") {
		return nil, nil
	}
	if yamlText(yamlGet(res, "type")) == "git" || yamlText(yamlGet(res, "repo")) != "" {
		p.Source = inventory.FromGit
		p.Resolved = yamlText(yamlGet(res, "repo")) + "#" + yamlText(yamlGet(res, "commit"))
	}
	if yamlText(yamlGet(m.value, "requiresBuild")) == "true" {
		p.Scripts = inventory.Yes
	}
	if yamlText(yamlGet(m.value, "hasBin")) == "true" {
		p.Bin = []string{""} // it has commands, but the names aren't stored
	}
	meta := yamlGet(m.value, "peerDependenciesMeta")
	for _, e := range yamlEntries(yamlGet(m.value, "peerDependencies")) {
		if yamlText(yamlGet(yamlGet(meta, e.key), "optional")) == "true" {
			p.OptionalPeers = append(p.OptionalPeers, e.key)
		} else {
			p.Peers = append(p.Peers, e.key)
		}
	}
	return b.add(p), nil
}

// normalizeKey brings the package keys of all formats to "name@version":
// "/name/1.0.0_react@17" (5), "/name@1.0.0(react@18.0.0)" (6) and
// "name@1.0.0" (9). Keys that are addresses stay as they are.
func normalizeKey(key string) string {
	key = stripPeers(key)
	rest, slash := strings.CutPrefix(key, "/")
	if !slash {
		return key
	}
	parts := strings.Split(rest, "/")
	n := 1
	if strings.HasPrefix(rest, "@") {
		n = 2
	}
	if len(parts) == n { // format 6: the last part is name@version
		return rest
	}
	if len(parts) < n {
		return key
	}
	return strings.Join(parts[:n], "/") + "@" + strings.SplitN(parts[n], "_", 2)[0]
}

// stripPeers removes the peer suffix: "(react@18.0.0)" or "_react@17".
func stripPeers(v string) string {
	if i := strings.IndexByte(v, '('); i > 0 {
		v = v[:i]
	}
	if v != "" && v[0] >= '0' && v[0] <= '9' { // names may have a "_": lodash._root
		v, _, _ = strings.Cut(v, "_")
	}
	return v
}
