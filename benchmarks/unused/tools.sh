#!/bin/sh
# Runs the tools for unused packages over the projects. No code of a project
# runs (see docker/guard.cjs), and there is no network except for PackGO.
# runs in the container: tools.sh <set> <raw> <tool>
export NODE_OPTIONS="--require /tools/guard.cjs --max-old-space-size=6000" PACKGO_CACHE_DIR=/cache
mkdir -p "$2/$3"
for p in /u/"$1"/*/; do
  n=$(basename "$p"); o=$2/$3/$n; [ -s "$o.json" ] && continue
  cd "$p" || continue; export BLOCKLOG="$o.blocked"; : > "$BLOCKLOG"
  case $3 in
    knip) timeout 300 knip --include files,dependencies --reporter json --no-progress --no-exit-code --no-config-hints > "$o.json" 2> "$o.err";;
    depcheck) # it knows no workspaces, so it runs in each folder with a manifest
      for m in $(find . -name package.json -not -path '*/node_modules/*' | head -30); do
        d=$(dirname "${m#./}"); f=$o; [ "$d" = . ] || f="$o~~$(echo "$d" | tr / '~')"
        timeout 300 depcheck "$d" --json > "$f.json" 2> "$f.err"
      done;;
    fallow) timeout 300 fallow dead-code --unused-deps --format json --no-cache > "$o.json" 2> "$o.err";;
    packgo) timeout 300 /bin2/packgo "$p" --only hygiene --output-format json --output-file "$o.json" > /dev/null 2> "$o.err";;
  esac
done
