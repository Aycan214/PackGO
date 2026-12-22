#!/bin/sh
# Installs the packages of the projects, because Knip and depcheck read them. No
# script of theirs runs, and no hook of the project.
# runs in the container: install.sh <set> <raw>
one() {
  p=$1 raw=$2; n=$(basename "$p"); [ -f "$p/.installed" ] && exit 0
  cd "$p" || exit; rm -f .pnpmfile.cjs .pnpmfile.mjs
  [ -f .yarnrc.yml ] && sed -i '/^yarnPath/d;/^npmAuthToken/d;/^plugins:/,/^[a-zA-Z]/{/^plugins:/d;/^[ -]/d}' .yarnrc.yml
  [ -f .yarnrc ] && sed -i '/yarn-path/d' .yarnrc
  if [ -f pnpm-lock.yaml ]; then timeout 400 pnpm install --ignore-scripts --ignore-pnpmfile --no-frozen-lockfile --config.manage-package-manager-versions=false --config.minimum-release-age=0 --config.node-linker=hoisted; r=$?
  elif [ -f yarn.lock ] && grep -q '^__metadata' yarn.lock; then YARN_IGNORE_PATH=1 YARN_ENABLE_SCRIPTS=false YARN_NODE_LINKER=node-modules YARN_ENABLE_IMMUTABLE_INSTALLS=false YARN_ENABLE_TELEMETRY=0 timeout 400 yarn install --mode=skip-build; r=$?
  elif [ -f yarn.lock ]; then timeout 400 node /tools/node_modules/yarn1/bin/yarn.js install --ignore-scripts --frozen-lockfile --ignore-engines --non-interactive; r=$?
  else timeout 400 npm ci --ignore-scripts --no-audit --no-fund --legacy-peer-deps; r=$?; [ $r = 0 ] || { timeout 400 npm install --ignore-scripts --no-audit --no-fund --legacy-peer-deps --no-package-lock; r=$?; }
  fi > "$raw/log/$n.install.txt" 2>&1
  touch "$p/.installed"; echo "$n $r" | tee -a "$raw/install.txt"
}
if [ -n "$3" ]; then one "$1" "$2"; exit 0; fi
mkdir -p "$2/log"
ls -d /u/"$1"/*/ | xargs -P 4 -I{} sh "$0" {} "$2" one
