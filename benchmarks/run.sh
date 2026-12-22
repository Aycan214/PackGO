#!/usr/bin/env bash
# Repeats PackGO's comparison with other tools. Needs Docker, Go, Python and Git.
#   run.sh known tuning|held-out|fresh [TOOL...]   known vulnerabilities in lock files
#   run.sh malware [TOOL...]                       200 malicious npm versions
#   run.sh unused tuning|held-out [HOW MANY]       unused packages (about an hour for all)
# Everything goes to ../packgo-bench next to the repository.
set -euo pipefail
export MSYS_NO_PATHCONV=1
cd "$(dirname "$0")"
here=$(pwd -W 2>/dev/null || pwd)
work="$(cd ../.. && (pwd -W 2>/dev/null || pwd))/packgo-bench"
mkdir -p "$work/bin" "$work/osv"
what=${1:-}; shift || true
node() { docker run --rm --label packgo-bench=1 --network none -v "$work:/work" -v "$here:/bench:ro" packgo-bench-node node "$@"; }

prepare() { # the tools, today's advisories for the labels, and today's databases
  docker image inspect packgo-bench-node >/dev/null 2>&1 || docker build -q -t packgo-bench-node -f docker/node.Dockerfile docker >/dev/null
  (cd .. && CGO_ENABLED=0 GOOS=linux go build -trimpath -o "$work/bin/packgo" .)
  [ -f "$work/osv/date" ] && return
  (for eco in npm Go; do curl -fsS --retry 3 -o "$work/osv/$eco.zip" "https://osv-vulnerabilities.storage.googleapis.com/$eco/all.zip" & done; wait)
  docker run --rm -v packgo-bench-trivy:/root/.cache ghcr.io/aquasecurity/trivy:0.77.0 image --download-db-only --quiet &
  docker run --rm -v packgo-bench-grype:/cache -e GRYPE_DB_CACHE_DIR=/cache anchore/grype:v0.124.0 db update >/dev/null &
  docker run --rm -v packgo-bench-osv:/db -v "$work/osv:/zips:ro" packgo-bench-node sh -c 'for e in npm Go; do mkdir -p /db/osv-scalibr/$e && cp /zips/$e.zip /db/osv-scalibr/$e/all.zip; done' &
  wait
  date -u +%FT%TZ > "$work/osv/date"
}

known() { # known SET TOOL,TOOL
  local d="$work/known-$1"; mkdir -p "$d/raw"
  if [ ! -f "$d/units.ok" ]; then
    bash known/units.sh "known/projects/$1.txt" "$d/clones" "$d/units"
    touch "$d/units.ok"
  fi
  echo "== labels"
  node /bench/known/inventory.mjs "/work/known-$1/units" "/work/known-$1/inventory.json" > "$d/inventory.log"
  python known/gomods.py "$d/units" "$d/gomods.json"
  python known/osvlabels.py "$work/osv/npm.zip" "$work/osv/Go.zip" "$d/inventory.json" "$d/gomods.json" "$d/candidates.json"
  node /bench/known/match.mjs "/work/known-$1/candidates.json" "/work/known-$1/hits-npm.json"
  go run ./known/gomatch "$d/candidates.json" "$d/hits-go.json"
  echo "== tools"
  python known/scan.py "$d/units" "$d/raw" "$work/bin" "$2"
  python known/score.py "$d/raw" "$d/hits-npm.json" "$d/hits-go.json" "$d/inventory.json" "$d/gomods.json" "$work/osv/npm.zip" "$work/osv/Go.zip" "$(cat "$work/osv/date")" -v | tee "$d/score.txt" | grep -v '^   '
}

malware() { # malware TOOL,TOOL
  local d="$work/malware"; mkdir -p "$d/raw" "$d/units"
  [ -f "$d/labels.json" ] || python known/malware.py "$work/osv/npm.zip" ../internal/lists/popular.txt "$d/units/malware" "$d/labels.json"
  python known/scan.py "$d/units" "$d/raw" "$work/bin" "$1"
  python known/malware_score.py "$d/raw" "$d/labels.json" | tee "$d/score.txt"
}

unused() { # unused SET [HOW MANY]: the first projects of the set, or all of them
  local set_=$1 r="/work/unused-$1"; mkdir -p "$work/unused-$1"
  volumes=(-v packgo-bench-projects:/u -v "$work:/work" -v "$here:/bench:ro")
  docker run --rm "${volumes[@]}" python:3.13-slim python /bench/unused/fetch.py "$set_" /u ${2:-}
  docker run --rm "${volumes[@]}" packgo-bench-node sh /bench/unused/install.sh "$set_" "$r"
  for tool in knip depcheck fallow; do
    docker run --rm --network none --memory 7g "${volumes[@]}" packgo-bench-node sh /bench/unused/tools.sh "$set_" "$r" $tool &
  done
  docker run --rm "${volumes[@]}" -v "$work/bin:/bin2:ro" -v packgo-bench-cache:/cache packgo-bench-node sh /bench/unused/tools.sh "$set_" "$r" packgo &
  wait
  docker run --rm --network none "${volumes[@]}" python:3.13-slim python -B /bench/unused/evidence.py "$set_" "$r" "$r.evidence.json" >/dev/null
  python -B unused/score.py "$set_" "$work/unused-$set_" "$work/unused-$set_.evidence.json" "unused/judged-$set_.json" packgo | tee "$work/unused-$set_.score.txt"
}

case "$what" in
  known) set_=${1:?tuning, held-out or fresh}; shift; tools=${*:-packgo osv-scanner trivy grype grype-default audit}; prepare; known "$set_" "${tools// /,}" ;;
  malware) tools=${*:-packgo osv-scanner trivy grype audit}; prepare; malware "${tools// /,}" ;;
  unused) set_=${1:?tuning or held-out}; prepare; unused "$set_" "${2:-}" ;;
  *) sed -n '2,6p' "$0"; exit 2 ;;
esac
