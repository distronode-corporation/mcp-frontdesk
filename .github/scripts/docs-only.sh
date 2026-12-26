#!/usr/bin/env bash
# SPDX-FileCopyrightText: Distronode Corporation
#
# SPDX-License-Identifier: Apache-2.0

# Prints `docs_only=true` when every file that differs from main is in the list below, else
# `docs_only=false`. ci.yml then keeps its nine test jobs on Linux and skips their build and
# tests. Anything unclear (another event, no base, a failed or empty diff) is `false`, which runs
# everything. Reads EVENT_NAME, REF and BEFORE from the environment, HEAD and origin/main from git.
set -uo pipefail

# Exact paths, not patterns. Only documents no test, script or package build reads: the ones npm
# publishes (package.json "files", so README.md, CHANGELOG.md, SPEC.md and SECURITY*.md) are not
# here on purpose, and a new document runs everything until it is added.
is_doc() {
  case "$1" in
    ARCHITECTURE.md | CODE_OF_CONDUCT.md | CONTRIBUTING.md) return 0 ;;
    DECISIONS.md | REVIEW.md | ROADMAP.md) return 0 ;;
    examples/basic-server/README.md) return 0 ;;
    *) return 1 ;;
  esac
}

full() {
  echo "Running everything: $1" >&2
  echo "docs_only=false"
  exit 0
}

case "${EVENT_NAME:-}" in
  # Compared with main itself, so a merge-queue entry stacked on another one that has not merged
  # yet counts that one's files too.
  pull_request | merge_group) base=origin/main ;;
  # A release tag is a push as well, and always runs everything.
  push)
    [ "${REF:-}" = refs/heads/main ] || full "a push that is not to main"
    base="${BEFORE:-}"
    ;;
  *) full "event '${EVENT_NAME:-}'" ;;
esac

start="$(git merge-base "$base" HEAD)" || full "no common commit with '$base'"
# Without rename detection a moved file is listed under its old name as well as its new one.
files="$(git diff --no-renames --name-only "$start" HEAD --)" || full "the diff failed"
[ -n "$files" ] || full "the diff is empty"

while IFS= read -r file; do
  is_doc "$file" || full "$file"
done <<< "$files"

echo "Only documents changed:" >&2
echo "$files" >&2
echo "docs_only=true"
