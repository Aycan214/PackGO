"""Picks projects by a rule, before anybody looks at them: the most starred
TypeScript, JavaScript and Go repositories with a lock file in the root that
PackGO was never tried on. usage: pick.py <out.txt> <lists of known projects...>"""
import json, os, sys, time, urllib.error, urllib.parse, urllib.request
out, seen = sys.argv[1], {l.split()[0].lower() for f in sys.argv[2:] for l in open(f, encoding='utf-8') if l.strip()}
def get(url):
    headers = {'User-Agent': 'benchmark', 'Accept': 'application/vnd.github+json'}
    if 'api.github.com' in url and os.environ.get('GH_TOKEN'): headers['Authorization'] = 'Bearer ' + os.environ['GH_TOKEN']
    for _ in range(5):
        try: return urllib.request.urlopen(urllib.request.Request(url, headers=headers), timeout=30)
        except urllib.error.HTTPError as e:
            if e.code not in (403, 429): return None
            time.sleep(65)
picked = []
for language, want, names in (('typescript', 14, None), ('javascript', 10, None), ('go', 8, ['go.sum'])):
    n, page = 0, 1
    while n < want and page <= 10:
        q = urllib.parse.quote(f'language:{language} stars:>10000 archived:false')
        found = get(f'https://api.github.com/search/repositories?q={q}&sort=stars&order=desc&per_page=100&page={page}')
        page += 1
        if found is None: break
        for it in json.load(found)['items']:
            repo = it['full_name']
            if n >= want: break
            if repo.lower() in seen or it['size'] > 600_000: continue
            raw = f'https://raw.githubusercontent.com/{repo}/{it["default_branch"]}/'
            if not any(get(raw + l) for l in names or ['package-lock.json', 'yarn.lock', 'pnpm-lock.yaml', 'bun.lock']): continue
            sha = json.load(get(f'https://api.github.com/repos/{repo}/commits/{it["default_branch"]}'))['sha']
            picked.append(f'{repo} {sha}'); n += 1; print(language, repo, flush=True)
open(out, 'w', encoding='utf-8', newline='\n').write('\n'.join(picked) + '\n')
