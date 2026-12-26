#!/usr/bin/env bash
# Runs inside the composite action (action.yml). Every input arrives as an
# environment variable, never interpolated into the script, so a hostile branch
# name or path cannot inject commands.
set -euo pipefail

OUT="${PQSIFT_OUT:-pqsift-report}"
args=(scan "${PQSIFT_PATH:-.}" --format all --out "$OUT")
[ -n "${PQSIFT_FAIL_ON:-}" ] && args+=(--fail-on "$PQSIFT_FAIL_ON")
[ -n "${PQSIFT_POLICY:-}" ] && args+=(--policy "$PQSIFT_POLICY")
[ -n "${PQSIFT_MANDATE:-}" ] && args+=(--mandate "$PQSIFT_MANDATE")
[ "${PQSIFT_REQUIRE_COMPLETE:-false}" = "true" ] && args+=(--require-complete)

# On a pull request, scan the base commit too, so that only new findings gate.
if [ "${PQSIFT_NEW_ONLY:-true}" = "true" ] && [ -n "${PQSIFT_BASE_SHA:-}" ]; then
  work="$(mktemp -d)"
  trap 'rm -rf "$work"; git worktree prune' EXIT
  git cat-file -e "$PQSIFT_BASE_SHA^{commit}" 2>/dev/null ||
    git fetch --quiet --depth=1 origin "$PQSIFT_BASE_SHA"
  git worktree add --quiet --detach "$work/base" "$PQSIFT_BASE_SHA"
  if [ -e "$work/base/${PQSIFT_PATH:-.}" ]; then
    pqsift scan "$work/base/${PQSIFT_PATH:-.}" --format cbom --out "$work/report" --quiet ||
      [ $? -eq 1 ] # a gate set in pqsift.toml may fail on the old code; the report is written
    args+=(--baseline "$work/report/cbom.json")
  fi
  git worktree remove --force "$work/base"
fi

code=0
pqsift "${args[@]}" || code=$?
# Nothing was written. A file found there came with the project, and could be a link to
# something on this machine that would then be shown to everybody.
[ "$code" -le 1 ] || exit "$code"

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
if [ "${PQSIFT_COMMENT:-false}" = "true" ] && [ -n "${PQSIFT_PR:-}" ] && [ -f "$OUT/summary.md" ]; then
  api="repos/$GITHUB_REPOSITORY/issues"
  existing="$(gh api "$api/$PQSIFT_PR/comments" --paginate \
    --jq '.[] | select(.user.type == "Bot" and (.body | startswith("<!-- pqsift-summary -->"))) | .id' |
    head -n 1)" || existing=""
  if [ -n "$existing" ]; then
    gh api --method PATCH "$api/comments/$existing" -F "body=@$OUT/summary.md" >/dev/null ||
      echo "::warning::pqsift could not update its comment (needs pull-requests: write)"
  else
    gh api --method POST "$api/$PQSIFT_PR/comments" -F "body=@$OUT/summary.md" >/dev/null ||
      echo "::warning::pqsift could not comment (needs pull-requests: write)"
  fi
fi
exit 0
