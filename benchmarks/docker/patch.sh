#!/bin/sh
# Knip loads settings files through jiti and depcheck evaluates some in a vm;
# both would run code of the scanned project.
set -e
cd /tools/node_modules
f=knip/dist/util/loader.js
grep -q 'const version = versions.get(filePath) ?? 0;' $f
sed -i "s#const version = versions.get(filePath) ?? 0;#if (filePath.startsWith('/u/')) { globalThis.__blocked(filePath); return {}; }\n        const version = versions.get(filePath) ?? 0;#" $f
f=depcheck/dist/utils/index.js
grep -q '^function evaluate(code) {' $f
sed -i "s#^function evaluate(code) {#function evaluate(code) {\n  globalThis.__blocked('code:' + Buffer.from(code).toString('base64')); return {};#" $f
