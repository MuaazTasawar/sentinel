#!/usr/bin/env bash
# Checks that the test total written in docs/testing.md matches what
# `cargo test --workspace` really ran, so the documented number cannot drift.
#
#   cargo test --workspace --no-fail-fast 2>&1 | tee test-output.txt
#   scripts/check-test-count.sh test-output.txt
#
# The total in the docs is the only place the number is written down; the
# README links to it instead of repeating it.
set -euo pipefail

output="${1:?usage: check-test-count.sh <cargo test output file>}"
doc="$(dirname "$0")/../docs/testing.md"

# Every test binary and doc-test run ends with a line such as
#   test result: ok. 14 passed; 0 failed; 0 ignored; ...
ran=$(grep -E '^test result: ' "$output" | awk '{ sum += $4 } END { print sum + 0 }')
failed=$(grep -E '^test result: ' "$output" | awk '{ sum += $6 } END { print sum + 0 }')
documented=$(grep -oE '^\*\*Total: [0-9]+ tests' "$doc" | grep -oE '[0-9]+' || true)

if [ -z "$documented" ]; then
  echo "no '**Total: N tests' line found in docs/testing.md"
  exit 1
fi
if [ "$ran" -eq 0 ]; then
  echo "no 'test result:' lines in $output; was it produced by cargo test?"
  exit 1
fi

echo "cargo test passed $ran tests ($failed failed); docs/testing.md says $documented"
if [ "$ran" -ne "$documented" ]; then
  echo "update the 'Tests by crate' table and the total in docs/testing.md to $ran"
  exit 1
fi
