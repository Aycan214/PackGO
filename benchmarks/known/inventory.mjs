// The packages of each lock file, read with the package managers' own code:
// Arborist (npm), @yarnpkg/lockfile and @yarnpkg/parsers (Yarn), pnpm's own
// lockfile reader. usage: node inventory.mjs <units dir> <out.json>
import { createRequire } from 'node:module'
import { readFileSync, readdirSync, existsSync, writeFileSync, mkdtempSync } from 'node:fs'
import path from 'node:path'
const require = createRequire('/tools/')
const { Arborist } = (() => { const A = require('@npmcli/arborist'); return { Arborist: A.Arborist || A } })()
const yarn1 = require('@yarnpkg/lockfile')
const { parseSyml } = require('@yarnpkg/parsers')
const [units, out] = process.argv.slice(2)
const result = {}
const add = (set, name, version) => { if (name && version && /^\d/.test(version)) set.add(name + '@' + version) }
// a registry or a mirror of it, not a repository or a file
const fromRegistry = url => /^https?:\/\/[^/]+\/(.*\/)?-\/[^/]+\.tgz/.test(url)
for (const u of readdirSync(units).sort()) {
  const dir = path.join(units, u), set = new Set()
  let kind = '', error = ''
  try {
    if (existsSync(dir + '/package-lock.json') || existsSync(dir + '/npm-shrinkwrap.json')) {
      kind = 'npm'
      const tree = await new Arborist({ path: dir }).loadVirtual()
      for (const n of tree.inventory.values()) {
        if (n.isRoot || n.isLink || n.isWorkspace || !n.location.includes('node_modules')) continue
        if (n.resolved && !fromRegistry(n.resolved)) continue
        add(set, n.packageName || n.name, n.version)
      }
    } else if (existsSync(dir + '/yarn.lock')) {
      const text = readFileSync(dir + '/yarn.lock', 'utf8')
      if (/^__metadata:/m.test(text)) {
        kind = 'yarn berry'
        for (const v of Object.values(parseSyml(text))) {
          const m = /^(@?[^@]+)@(?:patch:.*?@)?npm(?::|%3A)([^#:]+)/.exec(v.resolution || '')
          if (m) add(set, m[1], v.version)
        }
      } else {
        kind = 'yarn 1'
        for (const [k, v] of Object.entries(yarn1.parse(text).object)) {
          const m = /^(@?[^@]+)@(?:npm:(@?[^@]+)@)?/.exec(k)
          if (v.resolved && !fromRegistry(v.resolved)) continue
          add(set, m[2] || m[1], v.version)
        }
      }
    } else if (existsSync(dir + '/pnpm-lock.yaml')) {
      kind = 'pnpm'
      const fs = require('@pnpm/lockfile.fs')
      // pnpm 11 and later put pnpm itself into a first document; the project
      // is in the last one.
      const docs = readFileSync(dir + '/pnpm-lock.yaml', 'utf8').split(/^---$/m)
      const tmp = mkdtempSync('/tmp/pnpm-')
      writeFileSync(tmp + '/pnpm-lock.yaml', docs.at(-1))
      let lock = await fs.readWantedLockfile(tmp, { ignoreIncompatible: false })
      // The reader of today drops the packages of formats before 9.
      if (!Object.keys(lock.packages || {}).length) lock = parseSyml(docs.at(-1))
      for (const [k, p] of Object.entries(lock.packages || {})) {
        if (p.resolution?.type || p.resolution?.tarball && !p.resolution.integrity) continue
        const m = /^\/?(@?[^@]+)@([^()_]+)/.exec(k) || /^\/((?:@[^/]+\/)?[^/]+)\/(\d[^()_]*)/.exec(k)
        if (m) add(set, p.name || m[1], p.version || m[2])
      }
    } else if (existsSync(dir + '/bun.lock')) {
      kind = 'bun'
      const { parse } = (await import('node:util')), text = readFileSync(dir + '/bun.lock', 'utf8')
      for (const v of Object.values(JSON.parse(text.replace(/,(\s*[}\]])/g, '$1')).packages)) {
        const i = v[0].lastIndexOf('@')
        add(set, v[0].slice(0, i), v[0].slice(i + 1))
      }
    } else continue
  } catch (e) { error = String(e.message).slice(0, 300) }
  result[u] = { kind, error, packages: [...set].sort() }
  console.log(u, kind, set.size, error)
}
writeFileSync(out, JSON.stringify(result, null, 1))
