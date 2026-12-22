"""The modules that each go.mod names (from Go 1.17 on: all that the build
uses), read by the go command itself. usage: gomods.py <units> <out.json>"""
import json, os, subprocess, sys
result = {}
for unit in sorted(os.listdir(sys.argv[1])):
    p = f'{sys.argv[1]}/{unit}/go.mod'
    if not os.path.exists(p): continue
    d = json.loads(subprocess.run(['go', 'mod', 'edit', '-json', p], capture_output=True, check=True).stdout)
    replaced = {r['Old']['Path']: r['New'] for r in d.get('Replace') or []}
    used = [replaced.get(r['Path'], r) for r in d.get('Require') or []]
    result[unit] = {'kind': 'go', 'go': d.get('Go', ''), 'packages': [m['Path'] + '@' + m['Version'] for m in used if m.get('Version')]}
json.dump(result, open(sys.argv[2], 'w', encoding='utf-8'), indent=1)
print(sum(len(d['packages']) for d in result.values()), 'modules in', len(result), 'Go projects')
