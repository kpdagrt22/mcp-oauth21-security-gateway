#!/usr/bin/env bash
# Runs each fuzz test for the given time, for example: scripts/fuzz.sh 30s
# Go saves an input that fails a test in testdata/fuzz. Commit it with the fix, and
# "go test" checks it from then on.
set -euo pipefail

cd "$(dirname "${BASH_SOURCE[0]}")/.."
time="${1:?how long to run each test, for example 30s}"

failed=()
while IFS=: read -r file line; do
  test="$(sed -E 's/^func (Fuzz[A-Za-z0-9_]*).*/\1/' <<< "${line}")"
  package="./$(dirname "${file}")"
  echo "==> ${test} in ${package}"
  if ! go test "${package}" -run '^$' -fuzz "^${test}\$" -fuzztime "${time}"; then
    failed+=("${test}")
  fi
done < <(grep -r --include='*_test.go' -E '^func Fuzz' internal cmd | sort)

if [[ ${#failed[@]} -gt 0 ]]; then
  echo
  echo "error: failed: ${failed[*]}. The inputs:" >&2
  git ls-files --others --exclude-standard -z -- '*/testdata/fuzz/*' | xargs -0 -r tail -n +1 >&2
  exit 1
fi
