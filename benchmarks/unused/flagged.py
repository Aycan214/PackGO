"""Reads what each tool calls unused: {(project, manifest, package): {tool: level}}."""
import json, os
def rows(which):
    out = []
    for l in open(os.path.dirname(os.path.abspath(__file__)) + '/commits.jsonl', encoding='utf8'):
        r = json.loads(l)
        if r['set'] == which: out.append({**r, 'name': r['repo'].replace('/', '_'), 'labels': r['removed']})
    return out
def load(p):
    try: return json.load(open(p, encoding='utf8'))
    except Exception: return None
def collect(which, raw, problems=None):
    out = {}
    def add(proj, man, name, tool, level): out.setdefault((proj, man, name), {}).setdefault(tool, level)
    for r in rows(which):
        n = r['name']
        for man, names in r['labels'].items():
            for x in names: add(n, man, x, 'maintainer', 'removed')
        for tool in sorted(os.listdir(raw)) if os.path.isdir(raw) else []:
            if not os.path.isdir(f'{raw}/{tool}') or tool == 'log': continue
            if tool == 'depcheck':
                ok = False
                for f in sorted(os.listdir(f'{raw}/{tool}')):
                    if f == n + '.json' or f.startswith(n + '~~') and f.endswith('.json'):
                        d = load(f'{raw}/{tool}/{f}')
                        if d is None: continue
                        ok = True
                        man = '/'.join([x for x in f[len(n):-5].strip('~').split('~') if x] + ['package.json'])
                        for x in d.get('dependencies', []) + d.get('devDependencies', []): add(n, man, x, tool, 'unused')
                if not ok and problems is not None: problems.setdefault(tool, []).append(n)
                continue
            d = load(f'{raw}/{tool}/{n}.json')
            if d is None or tool == 'fallow' and 'unused_dependencies' not in d or tool.startswith('packgo') and any(c['id'] == 'hygiene' and c['status'] in ('skipped', 'error') for c in d['checks']):
                if problems is not None: problems.setdefault(tool, []).append(n)
                continue
            if tool.startswith('knip'):
                for i in d['issues']:
                    for g in ('dependencies', 'devDependencies'):
                        for x in i.get(g, []): add(n, i['file'], x['name'], tool, 'unused')
            elif tool.startswith('fallow'):
                for g in ('unused_dependencies', 'unused_dev_dependencies', 'unused_optional_dependencies'):
                    for x in d.get(g, []): add(n, x['path'], x['package_name'], tool, 'unused')
            elif tool.startswith('packgo'):
                for f in d['findings']:
                    if f['rule_id'] == 'hygiene.unused-files':
                        for x in f['packages']: add(n, f['url'], x['name'], tool, 'idle')
                    if f['rule_id'] not in ('hygiene.unused', 'hygiene.unused-dev'): continue
                    if f.get('package'): add(n, f['url'], f['package']['name'], tool, f['confidence'])
                    for x in f.get('packages') or []: add(n, f['url'], x['name'], tool, 'unclear')
    return out
