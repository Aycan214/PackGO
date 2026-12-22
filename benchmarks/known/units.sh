#!/usr/bin/env bash
# One folder per lock file, with the manifests that belong to it and nothing
# else, so that every tool sees the same input.
# usage: units.sh <projects.txt> <clones> <out>
set -euo pipefail
list=$1; mkdir -p "$2" "$3"; clones=$(cd "$2" && pwd); out=$(cd "$3" && pwd)
one() {
  repo=$1 sha=$2 n=${1/\//_} p="$clones/${1/\//_}"
  if [ ! -f "$p/.git/ok" ]; then
    rm -rf "$p"; git init -q "$p"
    git -C "$p" config core.symlinks false; git -C "$p" config core.longpaths true; git -C "$p" config core.autocrlf false
    git -C "$p" remote add origin "https://github.com/$repo"
    git -C "$p" sparse-checkout set --no-cone package.json package-lock.json npm-shrinkwrap.json yarn.lock pnpm-lock.yaml bun.lock pnpm-workspace.yaml .npmrc .yarnrc.yml go.mod go.sum
    git -C "$p" fetch -q --depth 1 --filter=blob:none origin "$sha"
    git -C "$p" -c advice.detachedHead=false checkout -q FETCH_HEAD 2>/dev/null
    touch "$p/.git/ok"
  fi
  (cd "$p" && git ls-files) | grep -E '(^|/)(package-lock\.json|npm-shrinkwrap\.json|yarn\.lock|pnpm-lock\.yaml|bun\.lock|go\.sum)$' |
    grep -viE '(^|/)(node_modules|vendor|testdata|fixtures?|__fixtures__|test-fixtures|__testfixtures__|__mocks__|__snapshots__|examples?|samples?|templates?|demos?|tests?|__tests__|e2e|playgrounds?|sandbox(es)?|benchmarks?|boilerplates?)/' |
    while read -r lock; do
      d=$(dirname "$lock"); u="$n"; [ "$d" = . ] || u="$n~${d//\//~}"
      mkdir -p "$out/$u"
      cp "$p/$lock" "$out/$u/"
      if [ "$(basename "$lock")" = go.sum ]; then cp "$p/$d/go.mod" "$out/$u/"; continue; fi
      (cd "$p/$d" && git ls-files | grep -E '(^|/)(package\.json|pnpm-workspace\.yaml|\.npmrc|\.yarnrc\.yml)$' || true) | while read -r f; do mkdir -p "$out/$u/$(dirname "$f")"; cp "$p/$d/$f" "$out/$u/$f"; done
    done || true
  echo "$repo"
}
export -f one; export clones out
tr -d '\r' < "$list" | grep . | xargs -P 8 -L 1 bash -c 'one "$0" "$1"'
ls "$out" | wc -l
