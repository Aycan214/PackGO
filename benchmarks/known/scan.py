"""Runs the scanners over all units. Every tool sees the same folders (lock
files and manifests, nothing else), read-only and in its own container.
usage: scan.py <units> <raw> <folder with the packgo binary> <tool,tool...>"""
import concurrent.futures, json, os, subprocess, sys, time
units, raw, binary, tools = sys.argv[1:]
RUN = ['docker', 'run', '--rm', '--label', 'packgo-bench=1', '--cpus', '2']
OFF = ['--network', 'none']
GRYPE = ['-e', 'GRYPE_DB_CACHE_DIR=/cache', '-e', 'GRYPE_DB_AUTO_UPDATE=false', '-e', 'GRYPE_DB_VALIDATE_AGE=false', '-e', 'GRYPE_CHECK_FOR_APP_UPDATE=false', '-v', 'packgo-bench-grype:/cache']
AUDIT = '''cp -r /src /tmp/w && cd /tmp/w
if [ -f package-lock.json ]; then npm audit --json --package-lock-only
elif [ -f pnpm-lock.yaml ]; then npm_config_manage_package_manager_versions=false pnpm --config.manage-package-manager-versions=false --pm-on-fail=ignore audit --json
elif [ -f yarn.lock ]; then
  sed -i "/^yarnPath/d;/^plugins:/,/^[a-z]/{/^plugins:/d;/^ /d}" .yarnrc.yml 2>/dev/null
  YARN_ENABLE_TELEMETRY=0 YARN_IGNORE_PATH=1 yarn npm audit --all --recursive --json
else echo no; fi'''
def commands(tool, src, unit):
    ro = ['-v', src + ':/src:ro']
    if tool == 'osv-scanner':
        return [RUN + OFF + ro + ['-v', 'packgo-bench-osv:/db', '-e', 'OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY=/db', 'ghcr.io/google/osv-scanner:v2.8.0', 'scan', 'source', '-r', '--offline', '--no-ignore', '--all-packages', '--format', 'json', '/src']]
    if tool == 'trivy':
        return [RUN + OFF + ro + ['-v', 'packgo-bench-trivy:/root/.cache', 'ghcr.io/aquasecurity/trivy:0.77.0', 'fs', '--scanners', 'vuln', '--include-dev-deps', '--list-all-pkgs', '--skip-db-update', '--skip-version-check', '--offline-scan', '--format', 'json', '/src']]
    if tool == 'grype-default':  # leaves out development packages
        return [RUN + OFF + ro + GRYPE + ['anchore/grype:v0.124.0', 'dir:/src', '-o', 'json']]
    if tool == 'grype':
        return [RUN + OFF + ro + ['-e', 'SYFT_JAVASCRIPT_INCLUDE_DEV_DEPENDENCIES=true', '-e', 'SYFT_CHECK_FOR_APP_UPDATE=false', '-v', raw + '/syft:/out', 'anchore/syft:v1.52.0', 'dir:/src', '-o', 'syft-json=/out/' + unit + '.json'],
                RUN + OFF + GRYPE + ['-v', raw + '/syft:/out:ro', 'anchore/grype:v0.124.0', 'sbom:/out/' + unit + '.json', '-o', 'json']]
    if tool == 'audit':  # what npm, pnpm and Yarn have built in
        return [RUN + ro + ['packgo-bench-node', 'sh', '-c', AUDIT]]
    if tool == 'packgo':
        return [RUN + ro + ['-v', binary + ':/bin2:ro', '-v', 'packgo-bench-cache:/cache', '-e', 'PACKGO_CACHE_DIR=/cache', 'packgo-bench-node', '/bin2/packgo', '/src', '--only', 'vuln,malware', '--keep', '*', '--output-format', 'json', '--output-file', '-']]
    sys.exit('unknown tool ' + tool)
def scan(job):
    tool, unit = job
    out = f'{raw}/{tool}/{unit}.json'
    if os.path.exists(out) and os.path.getsize(out): return
    start, error, code = time.time(), '', 0
    for c in commands(tool, units + '/' + unit, unit):
        try: r = subprocess.run(c, capture_output=True, timeout=600)
        except subprocess.TimeoutExpired: error, code = 'timeout', -1; break
        code, error = r.returncode, r.stderr.decode('utf-8', 'replace')[-1500:]
    if code != -1: open(out, 'wb').write(r.stdout)
    open(out[:-5] + '.err', 'w', encoding='utf-8').write(error)
    print(f'{tool} {unit} exit {code} {time.time() - start:.1f} s', flush=True)
jobs = []
os.makedirs(raw + '/syft', exist_ok=True)
for tool in tools.split(','):
    os.makedirs(f'{raw}/{tool}', exist_ok=True)
    for unit in sorted(os.listdir(units)):
        if tool == 'audit' and not {'package-lock.json', 'pnpm-lock.yaml', 'yarn.lock', 'bun.lock'} & set(os.listdir(units + '/' + unit)): continue
        jobs.append((tool, unit))
with concurrent.futures.ThreadPoolExecutor(5) as pool: list(pool.map(scan, jobs))
