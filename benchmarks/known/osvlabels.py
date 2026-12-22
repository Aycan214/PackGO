"""Labels for the vulnerability part: which advisories of the OSV dump (npm
and Go) hold for which package version of each unit. Ranges are compared by
node-semver (npm) and golang.org/x/mod/semver (Go), not by PackGO's own code.
Step 1 (this file) collects candidates; step 2 is match.mjs / match.go.
usage: osvlabels.py <npm.zip> <Go.zip> <inv.json> <gomods.json> <out.json>"""
import json, sys, zipfile
npmzip, gozip, inv, gomods, out = sys.argv[1:]
want = {'npm': {}, 'Go': {}}
for f, eco in ((inv, 'npm'), (gomods, 'Go')):
    for u, d in json.load(open(f, encoding='utf8')).items():
        for p in d['packages']:
            name, _, v = p.rpartition('@')
            want[eco].setdefault(name, set()).add(v)
cands = []
for z, eco in ((npmzip, 'npm'), (gozip, 'Go')):
    with zipfile.ZipFile(z) as zf:
        for n in zf.namelist():
            a = json.loads(zf.read(n))
            if a.get('withdrawn'): continue
            for aff in a.get('affected', []):
                p = aff.get('package', {})
                if p.get('ecosystem') != eco or p.get('name') not in want[eco]: continue
                cands.append({'eco': eco, 'id': a['id'], 'aliases': a.get('aliases', []) + a.get('related', []) * 0, 'name': p['name'], 'have': sorted(want[eco][p['name']]),
                    'ranges': [r['events'] for r in aff.get('ranges', []) if r.get('type') in ('SEMVER', 'ECOSYSTEM')], 'versions': aff.get('versions', []),
                    'severity': a.get('database_specific', {}).get('severity', ''), 'published': a.get('published', ''), 'modified': a.get('modified', ''),
                    'fixed': [e['fixed'] for r in aff.get('ranges', []) for e in r['events'] if 'fixed' in e]})
json.dump(cands, open(out, 'w', encoding='utf8'))
print(len(cands), 'advisory entries for', len(want['npm']), 'npm and', len(want['Go']), 'Go names')
