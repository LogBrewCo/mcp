#!/usr/bin/env bash
# Measure what the test suite proves, so a change to the tests can show it
# keeps that proof. Run it on the base commit and on the change, then compare.
#   scripts/test-proof.sh coverage
#     Line and branch coverage of the server code (tests excluded). Missed
#     lines and missed branches must not grow.
#   scripts/test-proof.sh mutants [CARGO_MUTANTS_OPTION...]
#     cargo-mutants against the full test suite, for example
#     `-f src/deadline.rs -F 'src/deadline.rs'`. The caught set must not shrink.
# Coverage needs a nightly toolchain with llvm-tools and cargo-llvm-cov;
# mutants needs cargo-mutants.
set -euo pipefail

cd "$(dirname "$0")/.."

case "${1:-}" in
coverage)
  cargo +nightly llvm-cov --locked --all-targets --branch --summary-only \
    --ignore-filename-regex '(^|/)tests(/|\.rs$)'
  # Server processes that tests start with a cleared environment write here.
  rm -f -- ./default_*.profraw
  ;;
mutants)
  shift
  cargo mutants --no-shuffle "$@" -- --all-targets
  ;;
*)
  printf 'Usage: %s coverage | mutants [CARGO_MUTANTS_OPTION...]\n' "$0" >&2
  exit 2
  ;;
esac
