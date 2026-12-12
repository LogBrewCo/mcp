#!/usr/bin/env bash
# Measure what the test suite proves, so a change to the tests can show it
# keeps that proof. Run it on the base commit and on the change, then compare.
#   scripts/test-proof.sh coverage
#     Line and branch coverage of the server code (tests excluded). Missed
#     lines and missed branches must not grow.
#   scripts/test-proof.sh mutants [CARGO_MUTANTS_OPTION...] [-- CARGO_TEST_ARG...]
#     cargo-mutants against the full test suite, for example
#     `-f src/deadline.rs -F 'src/deadline.rs'`, or against the tests that the
#     arguments after `--` select. The caught set must not shrink.
#   scripts/test-proof.sh by-test OUTDIR
#     The test count, the wall time of 3 `cargo test` runs, and the lines and
#     branch outcomes of the server code that each test covers on its own.
#   scripts/test-proof.sh compare BEFORE_OUTDIR AFTER_OUTDIR
#     The totals of 2 by-test runs, and each line or branch outcome that only
#     the BEFORE run covers, with the tests that cover it.
#   scripts/test-proof.sh redundant OUTDIR
#     The tests whose lines and branch outcomes other tests also cover, slowest
#     first, and each test whose coverage 1 other test holds in full.
#   scripts/test-proof.sh lines OUTDIR OUT.diff TEST_NAME...
#     A diff that marks the lines that the named tests cover, for
#     `scripts/test-proof.sh mutants --in-diff OUT.diff`.
#   scripts/test-proof.sh names OUTDIR SECONDS
#     The names of the tests that took less than SECONDS alone in a by-test
#     run. cargo-mutants stops a test run after `--timeout` seconds, so the
#     slowest deadline tests cannot run under every mutant.
#   scripts/test-proof.sh kills MUTANTS_OUTDIR
#     The outcome of each mutant and the tests that failed under it, named as
#     by-test names them. Run the mutants with
#     `-- --all-targets --no-fail-fast -- --exact NAME...`, so every test
#     binary runs.
#   scripts/test-proof.sh lost KILLS_FILE TEST_ID...
#     Each mutant that only the named tests kill, and each mutant that timed
#     out before a test failed. Removing the named tests can lose these.
# Coverage needs a nightly toolchain with llvm-tools and cargo-llvm-cov;
# mutants needs cargo-mutants.
set -euo pipefail

cd "$(dirname "$0")/.."
# llvm-cov names files by their physical path.
root=$(pwd -P)

# Prints a unique key per covered line ("L path:line") and per taken branch
# outcome ("B path:line:block:branch") of an LCOV file, without test code.
reduce() {
  awk -v root="$root/" -v skip="$2" '
    BEGIN { while ((getline line < skip) > 0) test[line] = 1 }
    /^SF:/ { file = substr($0, 4); server = index(file, root "src/") == 1; file = substr(file, length(root) + 1) }
    server && /^DA:/ { split(substr($0, 4), f, ","); key = file ":" f[1]
                       if (!(key in test) && f[2] > 0) print "L " key }
    server && /^BRDA:/ { split(substr($0, 6), f, ","); key = file ":" f[1]
                         if (!(key in test) && f[4] != "-" && f[4] != "0") print "B " key ":" f[2] ":" f[3] }
  ' "$1" | sort -u
}

# Prints "path:line" for each line of a #[cfg(test)] item in the server code.
test_lines() {
  git ls-files 'src/*.rs' | while read -r file; do
    awk -v file="$file" '
      /^[[:space:]]*#\[cfg\(test\)\]/ { inside = 1; depth = 0; opened = 0 }
      inside { print file ":" NR
               depth += gsub(/\{/, "{") - gsub(/\}/, "}")
               if (depth > 0) opened = 1
               if ((opened && depth == 0) || (!opened && /;[[:space:]]*$/)) inside = 0 }
    ' "$file"
  done
}

now() { perl -MTime::HiRes=time -e 'printf "%.3f", time'; }

# Runs 1 test of the by-test list on its own and keeps its coverage.
one() {
  local exe=${1%%$'\t'*} name=${1#*$'\t'} id dir status=0 start seconds pid
  id="$(basename "$exe" | sed 's/-[0-9a-f]*$//')__${name//::/__}"
  dir=$out/profiles/$id
  mkdir -p "$dir"
  start=$(now)
  LLVM_PROFILE_FILE="$dir/%p-%m.profraw" "$exe" --exact "$name" --test-threads 1 --quiet >"$dir/log" 2>&1 &
  pid=$!
  wait "$pid" || status=$?
  seconds=$(echo "$(now) - $start" | bc)
  if [[ -d "$out/server/$pid" ]]; then
    find "$out/server/$pid" -name '*.profraw' -exec mv {} "$dir"/ \;
    rm -rf "${out:?}/server/$pid"
  fi
  "$tools/llvm-profdata" merge -sparse "$dir"/*.profraw -o "$dir/profdata"
  "$tools/llvm-cov" export -format=lcov -instr-profile "$dir/profdata" \
    -ignore-filename-regex="$ignore" "$real" -object "$exe" >"$dir/lcov"
  reduce "$dir/lcov" "$out/test-lines" >"$out/tests/$id.cov"
  printf '%s\t%s\t%s\n' "$id" "$status" "$seconds" >>"$out/results.tsv"
  rm -f "$dir"/*.profraw "$dir/lcov"
}

by_test() {
  out=$(mkdir -p "$1" && cd "$1" && pwd)
  local target=${CARGO_TARGET_DIR:-$root/target} run start
  tools=$(rustc +nightly --print sysroot)/lib/rustlib/$(rustc +nightly -vV | sed -n 's/^host: //p')/bin
  ignore='(\.cargo/(registry|git)/|/rustc/|/lib/rustlib/|/tests(/|\.rs$))'
  exes() { jq -r 'select(.reason=="compiler-artifact" and .profile.test==true and .executable!=null) | .executable'; }

  cargo test --locked --all-targets --no-run --quiet
  : >"$out/timing"
  for run in 1 2 3; do
    start=$(now)
    cargo test --locked --all-targets -- --test-threads=2 >"$out/run-$run.log" 2>&1
    echo "$run $(echo "$(now) - $start" | bc)" >>"$out/timing"
  done
  grep -h '^test result' "$out/run-1.log" | awk '{p += $4; f += $6} END {print "passed", p, "failed", f}' >"$out/count"

  export CARGO_TARGET_DIR=$target/by-test
  # Instrumented builds and test listings write profiles that no test owns.
  RUSTFLAGS="-C instrument-coverage -Z coverage-options=branch --cap-lints warn" \
    LLVM_PROFILE_FILE="$out/unowned/%p-%m.profraw" \
    cargo +nightly test --quiet --locked --all-targets --no-run --message-format=json | exes >"$out/exes"
  # Tests start the server with a cleared environment, so a wrapper names each
  # server profile after the test process that started it.
  bin=$CARGO_TARGET_DIR/debug/logbrew-mcp real=$CARGO_TARGET_DIR/debug/logbrew-mcp.real
  mv "$bin" "$real"
  trap 'rm -f "$bin"; mv "$real" "$bin"' EXIT
  {
    echo '#!/bin/bash'
    echo "export LLVM_PROFILE_FILE=\"$out/server/\$PPID/%p-%m.profraw\""
    echo "exec \"$real\" \"\$@\""
  } >"$bin"
  chmod +x "$bin"
  objects=("$real")
  while read -r exe; do objects+=(-object "$exe"); done <"$out/exes"
  rm -rf "$out/profiles" "$out/server" "$out/tests" "$out/results.tsv"
  mkdir -p "$out/profiles" "$out/server" "$out/tests"
  test_lines >"$out/test-lines"
  while read -r exe; do
    LLVM_PROFILE_FILE="$out/unowned/%p-%m.profraw" "$exe" --list --format terse | sed -n 's/: test$//p' | sed "s|^|$exe	|"
  done <"$out/exes" >"$out/test-list"
  export out tools ignore root real
  export -f one now reduce
  tr '\n' '\0' <"$out/test-list" | xargs -0 -n 1 -P "${BY_TEST_JOBS:-2}" bash -c "one \"\$1\"" sh
  find "$out/profiles" -name profdata >"$out/profdata-list"
  "$tools/llvm-profdata" merge -sparse -f "$out/profdata-list" -o "$out/all.profdata"
  "$tools/llvm-cov" report -summary-only -instr-profile "$out/all.profdata" \
    -ignore-filename-regex="$ignore" "${objects[@]}" | tail -n 1 >"$out/total"
  rm -rf "$out/profiles" "$out/server" "$out/unowned"
  rm -f -- ./default_*.profraw
}

# Prints "test key" for every covered key of every test in a by-test OUTDIR.
keys() {
  for file in "$1"/tests/*.cov; do
    sed "s|^|$(basename "$file" .cov) |" "$file"
  done
}

compare() {
  local label dir lost
  for label in before after; do
    [[ $label == before ]] && dir=$1 || dir=$2
    printf '%s: %s tests, %s failed alone, %s, %s lines, %s branch outcomes\n' "$label" \
      "$(wc -l <"$dir/results.tsv" | tr -d ' ')" "$(awk -F'\t' '$2 != 0' "$dir/results.tsv" | wc -l | tr -d ' ')" \
      "$(cat "$dir/count")" "$(sort -u "$dir"/tests/*.cov | grep -c '^L')" "$(sort -u "$dir"/tests/*.cov | grep -c '^B')"
    printf '  wall seconds: %s\n  llvm-cov TOTAL: %s\n' "$(awk '{print $2}' "$dir/timing" | tr '\n' ' ')" "$(cat "$dir/total")"
  done
  lost=$(comm -23 <(cat "$1"/tests/*.cov | sort -u) <(cat "$2"/tests/*.cov | sort -u))
  printf 'keys only before covers: %s\n' "$(grep -c . <<<"$lost" || true)"
  [[ -z $lost ]] || keys "$1" | awk 'NR == FNR { lost[$0] = 1; next } ($2 " " $3) in lost { owner[$2 " " $3] = owner[$2 " " $3] " " $1 }
    END { for (key in owner) print "  " key " <-" owner[key] }' <(printf '%s\n' "$lost") - | sort
  printf 'removed tests:\n'
  comm -23 <(cut -f1 "$1/results.tsv" | sort) <(cut -f1 "$2/results.tsv" | sort) | sed 's/^/  /'
}

redundant() {
  printf 'covered by the other tests, slowest first:\n'
  keys "$1" | awk -v results="$1/results.tsv" '
    BEGIN { while ((getline line < results) > 0) { split(line, f, "\t"); seconds[f[1]] = f[3] } }
    { owns[$1] = owns[$1] SUBSEP $2 " " $3 }
    END { for (t in owns) print seconds[t] "\t" t "\t" owns[t] }' | sort -t$'\t' -k1,1 -rn |
    awk -F'\t' '{ n = split($3, k, SUBSEP); test[NR] = $2; secs[NR] = $1; size[NR] = n - 1
                  for (i = 2; i <= n; i++) { key[NR, i] = k[i]; count[k[i]]++ } }
      END { for (t = 1; t <= NR; t++) { free = 1
              for (i = 2; i <= size[t] + 1; i++) if (count[key[t, i]] < 2) { free = 0; break }
              if (!free) continue
              for (i = 2; i <= size[t] + 1; i++) count[key[t, i]]--
              printf "  %ss %s keys %s\n", secs[t], size[t], test[t] } }'
  printf 'covered in full by 1 other test:\n'
  keys "$1" | awk '{ owns[$1, $2 " " $3] = 1; list[$1] = list[$1] SUBSEP $2 " " $3; n[$1]++ }
    END { for (a in list) { split(substr(list[a], 2), k, SUBSEP)
            for (b in list) { if (a == b || n[b] < n[a]) continue; all = 1
              for (i = 1; i <= n[a]; i++) if (!((b, k[i]) in owns)) { all = 0; break }
              if (all) print "  " a " <= " b } } }' | sort
}

lines() {
  local dir=$1 target=$2 name id ids
  shift 2
  : >"$target.keys"
  for name in "$@"; do
    ids=$(cut -f1 "$dir/results.tsv" | grep -E "__${name}\$" || true)
    [[ -n $ids ]] || { printf 'no coverage for %s\n' "$name" >&2; exit 1; }
    while read -r id; do awk '/^L / { print substr($0, 3) }' "$dir/tests/$id.cov"; done <<<"$ids" >>"$target.keys"
  done
  sort -t: -k1,1 -k2,2n -u "$target.keys" | awk -F: -v root="$root" '
    function flush() { if (count) { print "@@ -" (first - 1) ",0 +" first "," count " @@"; printf "%s", body } count = 0; body = "" }
    $1 != file { flush(); file = $1; delete source; n = 0
                 while ((getline line < (root "/" file)) > 0) source[++n] = line
                 print "--- a/" file; print "+++ b/" file }
    { if (count && $2 != last + 1) flush()
      if (!count) first = $2
      count++; last = $2; body = body "+" source[$2] "\n" }
    END { flush() }' >"$target"
  rm -f "$target.keys"
  printf '%s lines in %s files\n' "$(grep -c '^+[^+]' "$target" || true)" "$(grep -c '^+++ ' "$target" || true)"
}

names() {
  awk -F'\t' -v limit="$2" 'NR == FNR { if ($3 < limit) fast[$1] = 1; next }
    { exe = $1; sub(/.*\//, "", exe); sub(/-[0-9a-f]*$/, "", exe); id = $2; gsub(/::/, "__", id)
      if ((exe "__" id) in fast) print $2 }' "$1/results.tsv" "$1/test-list" | sort -u
}

kills() {
  local dir=$1/mutants.out summary name log
  jq -r '.outcomes[] | select(.scenario != "Baseline") | [.summary, .scenario.Mutant.name, .log_path] | @tsv' \
    "$dir/outcomes.json" | while IFS=$'\t' read -r summary name log; do
    # cargo test --verbose names each test binary before it runs it.
    printf '%s\t%s\t%s\n' "$summary" "$name" "$(awk '
      match($0, /^ +Running `[^ `]+/) { exe = substr($0, RSTART, RLENGTH); sub(/.*\//, "", exe)
                                       binary = exe ~ /-[0-9a-f]+$/ ? exe : ""; sub(/-[0-9a-f]+$/, "", binary) }
      binary != "" && /^test .* \.\.\. FAILED$/ { id = $2; gsub(/::/, "__", id); printf "%s%s__%s", sep, binary, id; sep = " " }
    ' "$dir/$log")"
  done
}

lost() {
  local file=$1
  shift
  awk -F'\t' -v named="$*" '
    BEGIN { n = split(named, list, " "); for (i = 1; i <= n; i++) gone[list[i]] = 1 }
    { k = split($3, test, " "); by = 0; kept = 0
      for (i = 1; i <= k; i++) if (test[i] in gone) by = 1; else kept = 1
      if ((by && !kept) || ($1 == "Timeout" && k == 0)) print }' "$file"
}

case "${1:-}" in
coverage)
  cargo +nightly llvm-cov --locked --all-targets --branch --summary-only \
    --ignore-filename-regex '(^|/)tests(/|\.rs$)'
  # Server processes that tests start with a cleared environment write here.
  rm -f -- ./default_*.profraw
  ;;
mutants)
  shift
  for argument in "$@"; do
    [[ $argument == -- ]] && exec cargo mutants --no-shuffle "$@"
  done
  cargo mutants --no-shuffle "$@" -- --all-targets
  ;;
by-test) by_test "${2:?Usage: $0 by-test OUTDIR}" ;;
compare) compare "${2:?Usage: $0 compare BEFORE AFTER}" "${3:?Usage: $0 compare BEFORE AFTER}" ;;
redundant) redundant "${2:?Usage: $0 redundant OUTDIR}" ;;
lines) [[ $# -ge 4 ]] || { printf 'Usage: %s lines OUTDIR OUT.diff TEST_NAME...\n' "$0" >&2; exit 2; }; shift; lines "$@" ;;
names) names "${2:?Usage: $0 names OUTDIR SECONDS}" "${3:?Usage: $0 names OUTDIR SECONDS}" ;;
kills) kills "${2:?Usage: $0 kills MUTANTS_OUTDIR}" ;;
lost) [[ $# -ge 3 ]] || { printf 'Usage: %s lost KILLS_FILE TEST_ID...\n' "$0" >&2; exit 2; }; shift; lost "$@" ;;
*)
  printf 'Usage: %s coverage | mutants [CARGO_MUTANTS_OPTION...] [-- CARGO_TEST_ARG...] | by-test OUTDIR | compare BEFORE AFTER | redundant OUTDIR | lines OUTDIR OUT.diff TEST_NAME... | names OUTDIR SECONDS | kills MUTANTS_OUTDIR | lost KILLS_FILE TEST_ID...\n' "$0" >&2
  exit 2
  ;;
esac
