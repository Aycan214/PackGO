// Writes cases.txt: what npm's own semver module says about many versions and
// ranges. Run: node generate.mjs <path to node_modules/semver> > cases.txt
import { createRequire } from 'module'
const semver = createRequire(import.meta.url)(process.argv[2])
const versions = ['0.0.0', '0.0.1', '0.0.2', '0.1.0', '0.1.5', '0.2.0', '1.0.0', '1.0.0-0', '1.0.0-alpha', '1.0.0-alpha.1', '1.0.0-alpha.beta', '1.0.0-beta.2', '1.0.0-beta.11', '1.0.0-rc.1', '1.2.0', '1.2.3', '1.2.3-beta', '1.2.4', '1.2.4-1', '1.3.0', '2.0.0', '2.0.0-0', '2.0.0-rc.1', '2.3.4', '3.0.0', '10.0.0', '01.2.3', '1.2', '1.2.3.4', 'v1.2.3', '=1.2.3', '1.2.3+build.5', 'latest', '', '1.2.3-01', '1.2.3-0a', '9007199254740992.0.0']
const parts = ['1', '1.2', '1.2.3', '1.x', '1.2.x', '*', 'x', '0', '0.1', '0.0.1', '0.0', '1.2.3-beta', '1.0.0-alpha', '2.0.0-rc.1', '2', '1.x.3', '1.2.3+b', 'v1.2.3']
const ranges = ['', '*', '||', 'latest', 'next', 'http://x/y.tgz', 'file:../a', '1.2.3 - 2.3.4', '1.2 - 2.3', '1 - 2', '1.2.3 - 2', '* - 2', '1 - *', '1.0.0-alpha - 2.0.0-rc.1', '>=1.0.0 <2.0.0', '>=1.2.3 <1.2.4 || ^2', '>1 <3', '^1 ^1.2', '1.2.3 || 2.x', 'foo || 1.x', '~> 1', '~>1.2', '^ 1.2.3', '>= 1.2.3 < 2', '1.2.3 1.2.4', '>=1.2.3-beta <1.2.4', '<1.2.3-beta', '^0.0', '^0', '^0.0.0', '>=0.0.0-0', '<=2.0.0-rc.1', '^1.2.3-beta.2', '>1.2.3-beta', '=1.2', '==1.2.3', '1.2.3.4', '1..2', '^1.0.0-0', '>x', '<x', '>=*', '<=1', '<1', '<1.2', '>1.2', '||1', '1 ||', '>01.0.0']
for (const p of parts) for (const op of ['', '^', '~', '>', '>=', '<', '<=', '=']) ranges.push(op + p)
for (const v of versions) console.log(['v', JSON.stringify(v), semver.valid(v) ? 1 : 0].join('\t'))
const good = versions.filter(v => semver.valid(v))
for (const a of good) for (const b of good) console.log(['c', JSON.stringify(a), JSON.stringify(b), semver.compare(a, b)].join('\t'))
for (const r of new Set(ranges)) { const ok = semver.validRange(r) !== null
  console.log(['r', JSON.stringify(r), ok ? 1 : 0].join('\t'))
  if (ok) console.log(['m', JSON.stringify(r), good.filter(v => semver.satisfies(v, r)).join(' ')].join('\t')) }
