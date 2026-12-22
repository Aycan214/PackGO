// Preloaded into every Node tool of the comparison: code of a scanned project
// (everything below /u) is never run. A module from there is empty, and its
// name goes to $BLOCKLOG, so that the scoring can forgive what a tool could
// not know because of this.
const Module = require('node:module'), fs = require('node:fs')
const log = f => { try { fs.appendFileSync(process.env.BLOCKLOG || '/dev/null', f + '\n') } catch {} }
globalThis.__blocked = log
for (const ext of ['.js', '.cjs', '.mjs', '.ts', '.node']) {
  const old = Module._extensions[ext]
  Module._extensions[ext] = function (m, f) {
    if (f.startsWith('/u/')) { log(f); m.exports = {}; return }
    return (old || Module._extensions['.js']).call(this, m, f)
  }
}
Module.registerHooks({
  load(url, ctx, next) {
    if (url.startsWith('file:///u/') && !url.endsWith('.json')) { log(decodeURIComponent(url.slice(7).split('?')[0])); return { format: 'module', source: 'export default {}', shortCircuit: true } }
    return next(url, ctx)
  }
})
