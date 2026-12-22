// Which candidate advisories really hold for the versions: OSV's evaluation
// rule with node-semver. usage: match.mjs <cands.json> <out.json>
import { createRequire } from 'node:module'
import { readFileSync, writeFileSync } from 'node:fs'
const semver = createRequire('/tools/')('semver')
const [cands, out] = process.argv.slice(2), hit = []
// "0" is before everything; GitHub also writes "13.0" for 13.0.0
const c = v => v === '0' ? '0.0.0-0' : semver.valid(v) ? v : semver.coerce(v).version
for (const a of JSON.parse(readFileSync(cands, 'utf8'))) if (a.eco == 'npm') for (const v of a.have) {
  let bad = a.versions.includes(v)
  for (const events of a.ranges) {
    let on = false
    const ver = e => c(Object.values(e)[0])
    for (const e of [...events].sort((x, y) => semver.compare(ver(x), ver(y)))) {
      if (e.introduced !== undefined && semver.gte(v, c(e.introduced))) on = true
      if (e.fixed !== undefined && semver.gte(v, c(e.fixed))) on = false
      if (e.last_affected !== undefined && semver.gt(v, c(e.last_affected))) on = false
    }
    bad ||= on
  }
  if (bad) hit.push({ eco: 'npm', id: a.id, aliases: a.aliases, name: a.name, version: v, severity: a.severity, fixed: a.fixed, modified: a.modified, published: a.published })
}
writeFileSync(out, JSON.stringify(hit))
console.log(hit.length, 'npm hits')
