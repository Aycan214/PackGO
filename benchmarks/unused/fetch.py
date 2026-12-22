"""Takes the projects just before the commit in which their maintainers removed
packages as unused. usage: fetch.py <set> <dir> [how many]"""
import concurrent.futures, io, os, re, sys, tarfile, urllib.request
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import flagged
which, root = sys.argv[1:3]
rows = flagged.rows(which)[:int(sys.argv[3]) if len(sys.argv) > 3 else None]
def fetch(r):
    d = f'{root}/{which}/{r["name"]}'
    if os.path.exists(d + '/.ok'): return
    url = f'https://codeload.github.com/{r["repo"]}/tar.gz/{r["parent"]}'
    try: data = urllib.request.urlopen(urllib.request.Request(url, headers={'User-Agent': 'benchmark'}), timeout=120).read()
    except Exception as e: print('gone:', r['repo'], e, flush=True); return
    os.makedirs(d, exist_ok=True)
    with tarfile.open(fileobj=io.BytesIO(data)) as t:
        for m in t:
            m.name = m.name.split('/', 1)[1] if '/' in m.name else ''
            if not m.name or not (m.isfile() or m.isdir()) or 'node_modules/' in m.name or re.search(r'[<>:"|?*]', m.name): continue
            try: t.extract(m, d, filter='data')
            except OSError: pass
    open(d + '/.ok', 'w').close()
with concurrent.futures.ThreadPoolExecutor(6) as pool: list(pool.map(fetch, rows))
