"""Scores the vulnerability scanners against the labels. An item is (unit,
package@version, advisory); advisories that OSV links as aliases are one.
usage: vulnscore.py <raw> <hits-npm> <hits-go> <inv> <gomods> <osv npm.zip> <osv Go.zip> [new-after] """
import json, sys, os, zipfile, collections, re, pickle
raw, hn, hg, inv, gm, zn, zg = sys.argv[1:8]
after = sys.argv[8] if len(sys.argv) > 8 else '9999'
J = lambda p: json.load(open(p, encoding='utf8'))
# alias groups from OSV itself, every ecosystem entry included
cache = os.path.dirname(zn) + '/alias.pickle'
if os.path.exists(cache) and os.path.getmtime(cache) > os.path.getmtime(zn): parent, info = pickle.load(open(cache, 'rb'))
else:
    parent, info = {}, {}
    def find(x):
        while parent.get(x, x) != x: x = parent[x]
        return x
    for z in (zn, zg):
        with zipfile.ZipFile(z) as f:
            for n in f.namelist():
                a = json.loads(f.read(n)); info[a['id']] = (a.get('published', ''), bool(a.get('withdrawn')))
                for b in a.get('aliases', []):
                    x, y = find(a['id']), find(b)
                    if x != y: parent[x] = y
    pickle.dump((parent, info), open(cache, 'wb'))
def find(x):
    while parent.get(x, x) != x: x = parent[x]
    return x
# A unit can hold both an npm and a Go project. Go modules have a domain in
# front; npm names have a slash only behind a scope.
isgo = lambda name: '/' in name and not name.startswith('@')
units = {}
for f in (inv, gm):
    for u, d in J(f).items():
        x = units.setdefault(u, {'packages': [], 'kind': 'go'}); x['packages'] += d['packages']
        if f == inv: x['kind'] = d['kind'] # the package manager of the npm part
have = collections.defaultdict(set)
for u, d in units.items():
    for p in d['packages']: have[u].add(p)
truth, meta = collections.defaultdict(set), {}
for f in (hn, hg):
    for h in J(f):
        k = (h['name'] + '@' + h['version'], find(h['id']))
        meta.setdefault(k, []).append(h)
        for u in units:
            if k[0] in have[u] and (h['eco'] == 'Go') == isgo(h['name']): truth[u].add(k)
apart = collections.Counter()
def norm_go(v): return v if v.startswith('v') else 'v' + v
def read(tool, u):
    p = f'{raw}/{tool}/{u}.json'
    if not os.path.exists(p) or not os.path.getsize(p): return None, None
    out, pkgs = set(), set()
    try:
        if tool == 'osv-scanner':
            for r in J(p)['results']:
                for q in r['packages']:
                    n, v = q['package']['name'], q['package']['version']
                    if q['package']['ecosystem'] == 'Go':
                        if n == 'stdlib': continue
                        v = norm_go(v)
                    pkgs.add(n + '@' + v)
                    for x in q.get('vulnerabilities', []): out.add((n + '@' + v, find(x['id'])))
        elif tool == 'trivy':
            for r in J(p).get('Results', []):
                for q in r.get('Packages', []): pkgs.add(q.get('Name', '') + '@' + (norm_go(q.get('Version', '')) if isgo(q.get('Name', '')) else q.get('Version', '')))
                for x in r.get('Vulnerabilities', []):
                    if x['PkgName'] == 'stdlib': continue
                    ids = x.get('VendorIDs') or [x['VulnerabilityID']]
                    v = norm_go(x['InstalledVersion']) if isgo(x['PkgName']) else x['InstalledVersion']
                    for i in ids[:1]: out.add((x['PkgName'] + '@' + v, find(i)))
        elif tool.startswith('grype'):
            for x in J(p)['matches']:
                a = x['artifact']
                if a['type'] not in ('npm', 'go-module') or a['name'] == 'stdlib': continue
                out.add((a['name'] + '@' + (norm_go(a['version']) if a['type'] == 'go-module' else a['version']), find(x['vulnerability']['id'])))
        elif tool == 'audit':
            txt = open(p, encoding='utf8').read(); kind = units[u]['kind']
            if kind == 'npm':
                d = json.loads(txt)
                if 'vulnerabilities' not in d: return None, None
                # npm names no versions: count every installed version in range
                for n, x in d['vulnerabilities'].items():
                    for via in x['via']:
                        if isinstance(via, dict):
                            i = find(via['url'].rsplit('/', 1)[-1])
                            for k in truth[u]:
                                if k[1] == i and k[0].rsplit('@', 1)[0] == via['name']: out.add(k)
                            if not any(k[1] == i and k[0].rsplit('@', 1)[0] == via['name'] for k in truth[u]): out.add((via['name'] + '@?', i))
            elif kind == 'pnpm':
                d = json.loads(txt)
                if 'advisories' not in d: return None, None
                for x in d['advisories'].values():
                    for f in x['findings']: out.add((x['module_name'] + '@' + f['version'], find(x['github_advisory_id'])))
            elif kind == 'yarn berry':
                for l in txt.splitlines():
                    if not l.strip(): continue
                    d = json.loads(l); c = d.get('children', {})
                    if 'Tree Versions' not in c or 'URL' not in c: continue
                    for v in c['Tree Versions']: out.add((d['value'] + '@' + v, find(c['URL'].rsplit('/', 1)[-1])))
            else: return None, None
        elif tool.startswith('packgo'):
            d = J(p)
            # Parts without a lock file: the versions are worked out, and the
            # labels know only what lock files say. They are checked apart (guessed.py).
            bare = {w.split(' has no lock file')[0].split(' and ')[0].rsplit('/', 1)[0] + '/' for w in d.get('notes') or [] if ' has no lock file' in w}
            for f in d['findings']:
                q = f.get('package')
                if not q or q['name'] in ('Go', 'stdlib', 'toolchain'): continue
                if bare and q['name'] + '@' + q['version'] not in have[u]: apart[tool] += len(f.get('advisories') or []); continue
                if f['rule_id'].startswith('malware'):
                    out.add((q['name'] + '@' + q['version'], find((f.get('advisories') or [{'id': '?'}])[0]['id'])))
                for a in f.get('advisories') or []: out.add((q['name'] + '@' + q['version'], find(a['id'])))
    except Exception as e: return None, repr(e)[:200]
    return out, pkgs
tools = [t for t in (*sorted(x for x in os.listdir(raw) if x.startswith('packgo')), 'osv-scanner', 'trivy', 'grype', 'grype-default', 'audit') if os.path.isdir(f'{raw}/{t}')]
new = {k for k in meta if min(h['published'] for h in meta[k]) >= after}
print('labels', sum(len(v - new) for v in truth.values()), 'in', sum(bool(v) for v in truth.values()), 'units; too new to count:', sum(len(v & new) for v in truth.values()))
detail = '-v' in sys.argv
for t in tools:
    c = collections.Counter(); miss, extra = collections.Counter(), collections.Counter(); bad = []
    for u in units:
        if t == 'audit' and units[u]['kind'] == 'go': continue
        got, why = read(t, u)
        if got is None: bad.append(u + (' ' + why if why else '')); c['fn'] += len(truth[u] - new); c['lost'] += len(truth[u] - new); continue
        tr = truth[u] - new; g = got - new
        c['tp'] += len(tr & g); c['fn'] += len(tr - g); c['extra'] += len(g - tr)
        for k in tr - g: miss[k] += 1
        for k in g - tr: extra[(u,) + k] += 1
        for k in tr:
            w = 'go' if isgo(k[0].rsplit('@', 1)[0]) else 'npm'; c[w + '_all'] += 1; c[w + '_tp'] += k in g
    n = c['tp'] + c['fn']
    print(f"{t:14} found {c['tp']:5}/{n} {100*c['tp']/max(n,1):5.1f}%  npm {c['npm_tp']}/{c['npm_all']}  go {c['go_tp']}/{c['go_all']}  not in labels {c['extra']}  in parts without a lock file {apart[t]}  units not read {len(bad)} (labels lost {c['lost']}) {bad[:6]}")
    if detail and '-u' in sys.argv:
        for u in units: # per unit
            got,_=read(t,u); tr=truth[u]
            if got is None: print('     ',u,'not read, labels',len(tr))
            elif got!=tr and (tr-got or got-tr): print('     ',u,'labels',len(tr),'missed',len(tr-got),'extra',len(got-tr),sorted(tr-got)[:3],sorted(got-tr)[:3])
    if detail and (len(sys.argv) < 11 or t in sys.argv[10]):
        print('   missed:', [(k, info.get(k[1]), meta[k][0]['id']) for k, _ in miss.most_common(12)]); print('   extra :', list(extra)[:14])
