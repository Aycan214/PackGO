#!/usr/bin/env bash
# Runs packgo and saves its exit code; the action's last step applies it, so
# the comment and the code-scanning upload happen even when the gate fails.
set -uo pipefail

out="$RUNNER_TEMP/packgo-report"
mkdir -p "$out"
rm -f "$out"/packgo-*

args=(check "${INPUT_PATH:-.}")
[ -n "${INPUT_LANG:-}" ] && args+=(--lang "$INPUT_LANG")
case "${INPUT_FAIL_ON:-}" in
  "" | none) ;;
  *) args+=(--fail-on "$INPUT_FAIL_ON") ;;
esac
[ -n "${INPUT_BASELINE:-}" ] && args+=(--baseline "$INPUT_BASELINE")
formats=json,markdown
[ "${INPUT_SARIF:-}" = true ] && formats=json,markdown,sarif
annotate="${INPUT_ANNOTATIONS:-false}"
if [ "$annotate" = auto ]; then
  # Public repositories get the same from code scanning.
  annotate=$(jq -r '.repository.private // false' "${GITHUB_EVENT_PATH:-/dev/null}" 2>/dev/null || echo false)
  [ "${INPUT_SARIF:-}" = true ] || annotate=true
fi
[ "$annotate" = true ] && formats="$formats,github"
read -r -a extra <<< "${INPUT_ARGS:-}"

cd "${GITHUB_WORKSPACE:-.}" || exit 2
packgo "${args[@]}" --output-format "$formats" --output-dir "$out" ${extra[@]+"${extra[@]}"}
code=$?

{
  echo "exit-code=$code"
  echo "report-dir=$out"
  if [ -f "$out/packgo-report.json" ]; then
    echo "score=$(jq -r '.readiness.score' "$out/packgo-report.json")"
    echo "verdict=$(jq -r '.readiness.verdict' "$out/packgo-report.json")"
  fi
  [ -f "$out/packgo-report.md" ] && echo "markdown=$out/packgo-report.md"
  [ -f "$out/packgo-report.sarif" ] && echo "sarif=$out/packgo-report.sarif"
} >> "$GITHUB_OUTPUT"
exit 0
