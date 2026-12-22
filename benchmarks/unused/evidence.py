"""For every package that a tool calls unused or that the maintainers removed:
where does its name stand in the project, which of its commands do scripts
call, and which other declared packages want it as a peer? Independent of
PackGO's code. usage (in the container): evidence.py <set> <raw dir> <out>"""
import json, os, re, sys, collections
import flagged
which, raw, out = sys.argv[1:4]
SKIP = {'node_modules', '.git', '.yarn', '.next', '.nuxt', 'coverage'}
LOCK = re.compile(r'(package-lock\.json|npm-shrinkwrap\.json|yarn\.lock|pnpm-lock\.yaml|bun\.lockb?|\.map|\.min\.js|\.snap)$')
items = flagged.collect(which, raw)
by = collections.defaultdict(list)
for k in items: by[k[0]].append(k)
res = {}
for proj, keys in sorted(by.items()):
    root = f'/u/{which}/{proj}'; files = []
    for d, ds, fs in os.walk(root):
        ds[:] = [x for x in ds if x not in SKIP]
        for f in fs:
            p = d + '/' + f
            if LOCK.search(f) or f == '.ok' or os.path.islink(p) or os.path.getsize(p) > 3_000_000: continue
            b = open(p, 'rb').read()
            if b'\0' in b[:4000]: continue
            files.append((p[len(root) + 1:], b.decode('utf8', 'replace')))
    mans = {os.path.dirname(p) for p, t in files if os.path.basename(p) == 'package.json'}
    def owner(p):
        d = os.path.dirname(p)
        while d and d not in mans: d = os.path.dirname(d)
        return d + '/package.json' if d else 'package.json'
    def meta(man, name):
        d = os.path.dirname(man)
        while True:
            p = f"{root}/{d + '/' if d else ''}node_modules/{name}/package.json"
            if os.path.exists(p):
                try: return json.load(open(p, encoding='utf8'))
                except Exception: return {}
            if not d: return {}
            d = os.path.dirname(d)
    names = {k[2] for k in keys}
    pats = {n: re.compile(r'(?:(?<=node_modules/)|(?<![\w@/.-]))(?:@types/)?' + re.escape(n) + r'(?![\w-])(?!\.(?:com|io|org))') for n in names}
    hits = collections.defaultdict(list)
    DOC = re.compile(r'(?i)\.(md|mdx|txt|rst)$|licen[cs]e|notice|changelog')
    for p, t in sorted(files, key=lambda f: bool(DOC.search(f[0]))):
        for n in names:
            if n not in t: continue
            for i, l in enumerate(t.split('\n'), 1):
                if n in l and pats[n].search(l):
                    if p.endswith('package.json') and re.match(r'\s*"' + re.escape(n) + r'"\s*:\s*"', l): continue
                    if len(hits[n]) < 40: hits[n].append([p, i, l.strip()[:160], owner(p)])
    for k in keys:
        _, man, n = k
        try: m = json.load(open(f'{root}/{man}', encoding='utf8'))
        except Exception: m = {}
        info = meta(man, n); b = info.get('bin') or {}
        bins = [n.split('/')[-1]] if isinstance(b, str) or not info else list(b)
        scripts = m.get('scripts') or {}
        used = [f'{s}: {c}'[:160] for s, c in scripts.items() if isinstance(c, str) and any(re.search(r'(?<![\w@/.-])' + re.escape(x) + r'(?![\w-])', c) for x in bins)]
        CMD = re.compile(r'(?i)\.(ya?ml|sh|bash|cmd|ps1)$|(^|/)(\.husky/[^/]+|Makefile|Dockerfile[^/]*|Procfile|justfile|\.lintstagedrc[^/]*|lint-staged[^/]*|lefthook[^/]*)$')
        rest = {x: v for x, v in m.items() if x not in ('dependencies', 'devDependencies', 'peerDependencies', 'optionalDependencies', 'scripts', 'name', 'keywords', 'description', 'files', 'exports', 'resolutions', 'overrides', 'pnpm', 'repository')}
        for x in bins:
            c = re.compile(r'(?:^|[\s"\'&|;(=/])' + re.escape(x) + r'(?=$|[\s"\';&|)])', re.M)
            q = c.search(json.dumps(rest))
            if q: used.append('package.json: ' + json.dumps(rest)[max(0, q.start() - 40):q.end() + 40])
            for p, t in files:
                if CMD.search(p) and len(used) < 6:
                    q = c.search(t)
                    if q: used.append(p + ': ' + t[max(0, q.start() - 40):q.end() + 40].replace('\n', ' '))
        peers = []
        for g in ('dependencies', 'devDependencies', 'optionalDependencies'):
            for o in m.get(g) or {}:
                mo = meta(man, o)
                if o != n and n in (mo.get('peerDependencies') or {}): peers.append(o + (' (optional)' if ((mo.get('peerDependenciesMeta') or {}).get(n) or {}).get('optional') else ''))
        base = n[7:].replace('__', '/', 1) if n.startswith('@types/') else ''
        if base and '/' in base: base = '@' + base
        res['|'.join(k)] = {'by': items[k], 'hits': hits[n], 'bins': used, 'peer_of': peers, 'types_for': base, 'base_has_types': any(meta(man, base).get(x) for x in ('types', 'typings')) if base else False, 'base_installed': bool(meta(man, base)) if base else False,
            'types_owners': sorted({owner(p) for p, t in files if not p.endswith('.json') and re.search(r'''['"]''' + re.escape(base) + r'''(/[^'"]*)?['"]''', t)})[:20] if base else [], 'installed': bool(info),
            'types_used': bool(base) and any(re.search(r'''['"]''' + re.escape(base) + r'''(/[^'"]*)?['"]''', t) for p, t in files if not p.endswith('.json')), 'text': (info.get('description') or '')[:100]}
    print(proj, len(keys), flush=True)
json.dump(res, open(out, 'w', encoding='utf8'), indent=1, ensure_ascii=False)
