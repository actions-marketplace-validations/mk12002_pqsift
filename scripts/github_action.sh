#!/usr/bin/env bash
# Runs inside the composite action (action.yml). Every input arrives as an
# environment variable, never interpolated into the script, so a hostile branch
# name or path cannot inject commands.
set -euo pipefail

OUT="${LATTICE_OUT:-lattice-report}"
args=(scan "${LATTICE_PATH:-.}" --format all --out "$OUT")
[ -n "${LATTICE_FAIL_ON:-}" ] && args+=(--fail-on "$LATTICE_FAIL_ON")
[ -n "${LATTICE_POLICY:-}" ] && args+=(--policy "$LATTICE_POLICY")
[ -n "${LATTICE_MANDATE:-}" ] && args+=(--mandate "$LATTICE_MANDATE")

# On a pull request, scan the base commit too, so that only new findings gate.
if [ "${LATTICE_NEW_ONLY:-true}" = "true" ] && [ -n "${LATTICE_BASE_SHA:-}" ]; then
  work="$(mktemp -d)"
  trap 'rm -rf "$work"; git worktree prune' EXIT
  git cat-file -e "$LATTICE_BASE_SHA^{commit}" 2>/dev/null ||
    git fetch --quiet --depth=1 origin "$LATTICE_BASE_SHA"
  git worktree add --quiet --detach "$work/base" "$LATTICE_BASE_SHA"
  if [ -e "$work/base/${LATTICE_PATH:-.}" ]; then
    lattice scan "$work/base/${LATTICE_PATH:-.}" --format cbom --out "$work/report" --quiet
    args+=(--baseline "$work/report/cbom.json")
  fi
  git worktree remove --force "$work/base"
fi

code=0
lattice "${args[@]}" || code=$?

if [ -f "$OUT/summary.md" ] && [ -n "${GITHUB_STEP_SUMMARY:-}" ]; then
  cat "$OUT/summary.md" >>"$GITHUB_STEP_SUMMARY"
fi
if [ -n "${GITHUB_OUTPUT:-}" ]; then
  {
    echo "exit-code=$code"
    echo "report-dir=$OUT"
  } >>"$GITHUB_OUTPUT"
fi

# Create the pull-request comment once, then keep updating it.
if [ "${LATTICE_COMMENT:-false}" = "true" ] && [ -n "${LATTICE_PR:-}" ] && [ -f "$OUT/summary.md" ]; then
  api="repos/$GITHUB_REPOSITORY/issues"
  existing="$(gh api "$api/$LATTICE_PR/comments" --paginate \
    --jq '.[] | select(.user.type == "Bot" and (.body | startswith("<!-- lattice-summary -->"))) | .id' |
    head -n 1)" || existing=""
  if [ -n "$existing" ]; then
    gh api --method PATCH "$api/comments/$existing" -F "body=@$OUT/summary.md" >/dev/null ||
      echo "::warning::Lattice could not update its comment (needs pull-requests: write)"
  else
    gh api --method POST "$api/$LATTICE_PR/comments" -F "body=@$OUT/summary.md" >/dev/null ||
      echo "::warning::Lattice could not comment (needs pull-requests: write)"
  fi
fi
exit 0
