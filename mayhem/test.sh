#!/usr/bin/env bash
#
# mayhem/test.sh — RUN this repo's OWN functional test suite (already built by mayhem/build.sh).
# exit 0 = pass. EDIT per repo. PATCH-grade oracle: after an agent patches the source, the grader
# rebuilds (build.sh) then runs this. DELETE this file if the repo has no meaningful tests.
#
# IMPORTANT:
#  * Must assert BEHAVIOR/OUTPUT, not just exit status. The oracle has to check asserted values /
#    golden-output diffs / known-answer results — so a PATCH that "fixes" a bug by making the program
#    exit(0) (or any no-op) FAILS here. Running inputs and checking only "exit 0 / didn't crash" is
#    NOT a functional test (it's trivially reward-hackable) — use the project's real assertion suite.
#  * Do NOT build here — mayhem/build.sh already compiled the test suite (with the project's normal
#    flags). This script only RUNS the pre-built tests and reports counts. If the test runner is
#    missing, that's a build.sh bug — fail loudly rather than silently rebuilding.
#  * REQUIRED OUTPUT — a CTRF (https://ctrf.io) summary so Mayhem/the PATCH grader reads the counts:
#      - writes a CTRF JSON report to ${CTRF_REPORT:-$SRC/ctrf-report.json}, and
#      - prints a one-line `CTRF {...}` marker to stdout (same JSON, compact).
#    Only `results.summary` (with tests/passed/failed/pending/skipped/other) is required.
#    Use the emit_ctrf helper below; it computes tests = passed+failed+skipped and sets the exit
#    code (0 iff failed==0). Map your framework's output to passed/failed/skipped.
set -uo pipefail
[ -n "${SOURCE_DATE_EPOCH:-}" ] || unset SOURCE_DATE_EPOCH
: "${MAYHEM_JOBS:=$(nproc)}"   # build parallelism; env-overridable, falls back to nproc (use -j"$MAYHEM_JOBS")
cd "$SRC"

# emit_ctrf <tool> <passed> <failed> [skipped] [pending] [other]
# Writes a CTRF report (file + stdout `CTRF {...}` marker) and returns non-zero iff failed>0.
emit_ctrf() {
  local tool="$1" passed="$2" failed="$3" skipped="${4:-0}" pending="${5:-0}" other="${6:-0}"
  local tests=$(( passed + failed + skipped + pending + other ))
  cat > "${CTRF_REPORT:-$SRC/ctrf-report.json}" <<JSON
{
  "results": {
    "tool": { "name": "$tool" },
    "summary": {
      "tests": $tests,
      "passed": $passed,
      "failed": $failed,
      "pending": $pending,
      "skipped": $skipped,
      "other": $other
    }
  }
}
JSON
  printf 'CTRF {"results":{"tool":{"name":"%s"},"summary":{"tests":%d,"passed":%d,"failed":%d,"pending":%d,"skipped":%d,"other":%d}}}\n' \
    "$tool" "$tests" "$passed" "$failed" "$pending" "$skipped" "$other"
  [ "$failed" -eq 0 ]
}

# 1) upstream's own gtest suite (test/CMakeLists.txt: `tests`, `buffer_tests` and, on Linux,
#    `ipc-srv-tests` — the gtest_add_tests targets CI runs via `make run-tests`), built by build.sh into
#    build-test/gtest. Each binary's per-test `[ OK ]` / `[ FAILED ]` / `[ SKIPPED ]` lines
#    are counted; a binary whose run does not end in its own `[==========] N tests ... ran`
#    summary with N == counted results, or exits non-zero, counts as failed.
GT="$SRC/build-test/gtest"
gt_passed=0 gt_failed=0 gt_skipped=0
# ipc-srv-tests' IpcServer listens on ~/.opencpn/opencpn-ipc and does not create the directory
# itself (the spawned ipc-client does, via GetSocketPath()), so make sure it exists.
[ -n "${HOME:-}" ] && mkdir -p "$HOME/.opencpn"
for bin in tests buffer_tests ipc-srv-tests; do
  if [ ! -x "$GT/$bin" ]; then
    echo "missing $GT/$bin — run mayhem/build.sh first" >&2
    gt_failed=$(( gt_failed + 1 )); continue
  fi
  gout=$(cd "${TMPDIR:-/tmp}" && "$GT/$bin" 2>&1); grc=$?
  echo "$gout"
  p=$(printf '%s\n' "$gout" | grep -cE '^\[ +OK \] ' || true)
  f=$(printf '%s\n' "$gout" | grep -cE '^\[ +FAILED +\] [^ ]+\.[^ ]+ \(' || true)
  k=$(printf '%s\n' "$gout" | grep -cE '^\[ +SKIPPED +\] [^ ]+\.[^ ]+ \(' || true)
  ran=$(printf '%s\n' "$gout" | sed -nE 's/^\[==========\] ([0-9]+) tests? from .* ran\..*/\1/p' | tail -1)
  if [ -z "$ran" ] || [ "$ran" -ne $(( p + f + k )) ] || [ "$ran" -eq 0 ]; then
    echo "$bin: no complete gtest summary (ran='${ran}', counted $(( p + f + k )))" >&2
    f=$(( f > 0 ? f : 1 ))
  fi
  [ "$grc" -ne 0 ] && [ "$f" -eq 0 ] && f=1
  gt_passed=$(( gt_passed + p )); gt_failed=$(( gt_failed + f )); gt_skipped=$(( gt_skipped + k ))
done

# 2) RUN the known-answer selftest build.sh produced (build-test/selftest): it
# checks decoded values from OpenCPN's mDNS responder (ocpn_service_callback
# replies parsed back through mdns.h), NMEA2000 PGN decoding (libs/N2KParser)
# an ISO 8211 write/read round trip (libs/iso8211) and NMEA 0183 sentence
# fields (libs/nmea0183), plugin catalog parsing (model/src/catalog_parser.cpp).
# build-test/ais_selftest adds AIS decoding (model/src/ais_decoder.cpp): the
# gpsd type-1 reference message's MMSI/position/status and a checksum reject.
# EXPECTED is the
# number of checks it runs; missing lines count as failures.
EXPECTED=30
RUNNER="$SRC/build-test/selftest"
AIS_RUNNER="$SRC/build-test/ais_selftest"
if [ ! -x "$RUNNER" ] || [ ! -x "$AIS_RUNNER" ]; then
  echo "missing $RUNNER or $AIS_RUNNER — run mayhem/build.sh first" >&2
  emit_ctrf "gtest+ocpn-selftest" "$gt_passed" $(( gt_failed + EXPECTED )) "$gt_skipped"
  exit 1
fi
out=$("$RUNNER" 2>&1); rc=$?
ais_out=$(cd "${TMPDIR:-/tmp}" && "$AIS_RUNNER" 2>&1); ais_rc=$?
out="$out
$ais_out"
echo "$out"
passed=$(printf '%s\n' "$out" | grep -c '^PASS ' || true)
failed=$(printf '%s\n' "$out" | grep -c '^FAIL ' || true)
missing=$(( EXPECTED - passed - failed ))
[ "$missing" -gt 0 ] && failed=$(( failed + missing ))
if ! printf '%s\n' "$out" | grep -q '^SELFTEST DONE'; then failed=$(( failed > 0 ? failed : 1 )); fi
if ! printf '%s\n' "$out" | grep -q '^AIS SELFTEST DONE'; then failed=$(( failed > 0 ? failed : 1 )); fi
{ [ "$rc" -ne 0 ] || [ "$ais_rc" -ne 0 ]; } && [ "$failed" -eq 0 ] && failed=1
emit_ctrf "gtest+ocpn-selftest" $(( gt_passed + passed )) $(( gt_failed + failed )) "$gt_skipped"
