#!/usr/bin/env bash
# Coverage measurement + per-file ratchet for the whole cli-rs workspace
# (root crate + crates/socketio, crates/p2p-control, crates/turn).
#
#   ./scripts/coverage.sh                    test the ratchet script, measure, print the per-file table, check the ratchet (exit 1 on regression)
#   ./scripts/coverage.sh --update           same, then record the current values in coverage-baseline.json (refuses if the tree violates it)
#   ./scripts/coverage.sh --update --prune   also remove baseline entries for files that no longer exist
#
# Needs: cargo-llvm-cov (stable toolchain, no nightly) and Node >= 22.
# Output: target/llvm-cov/coverage.json (llvm-cov JSON export), deleted before every run so a failed
# measurement can never leave an old report to be checked. Nothing is written to tracked paths except
# coverage-baseline.json, and only with --update.
# Takes about six minutes: a full instrumented build plus the whole test suite.
# Policy: docs/testing/coverage.md   Details: docs/testing/coverage/cli.md
set -euo pipefail

cd "$(dirname "$0")/.."

# Validate arguments first: a wrong one must fail now, not after the six-minute measurement.
if [ "$#" -eq 0 ]; then
  :
elif [ "$#" -eq 1 ] && [ "$1" = "--update" ]; then
  :
elif [ "$#" -eq 2 ] && [ "$1" = "--update" ] && [ "$2" = "--prune" ]; then
  :
else
  echo "usage: scripts/coverage.sh [--update [--prune]]" >&2
  exit 2
fi

# The ratchet script gates every later task, so it must itself be at 100% (seconds to run).
node --test --experimental-test-coverage \
  --test-coverage-lines=100 --test-coverage-branches=100 --test-coverage-functions=100 \
  scripts/coverage-check.test.mjs

rm -f target/llvm-cov/coverage.json
mkdir -p target/llvm-cov
cargo llvm-cov --workspace --json --output-path target/llvm-cov/coverage.json
node scripts/coverage-check.mjs "$@"
