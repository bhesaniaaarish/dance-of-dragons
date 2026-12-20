#!/usr/bin/env bash
# Sanitizer environment for a fuzzing session. Source this, do not run it.
# Every value here is part of the crash record: if you change one, the replay
# command in an old crash report no longer applies.

export ASAN_OPTIONS="abort_on_error=1:detect_leaks=0:allocator_may_return_null=1:symbolize=1"
export UBSAN_OPTIONS="print_stacktrace=1:halt_on_error=0"
export MSAN_OPTIONS="halt_on_error=1:exit_code=86"
export LC_ALL=C
export TZ=UTC

# Keep the corpus and crash artefacts next to the harness.
export ARTIFACT_PREFIX="${ARTIFACT_PREFIX:-crashes/}"

fuzz_run() {
  # fuzz_run <binary> [extra libFuzzer flags...]
  local bin="${1:?usage: fuzz_run <binary> [flags]}"
  shift
  "$bin" corpus/ \
    -max_len=65536 \
    -timeout=10 \
    -rss_limit_mb=2048 \
    -artifact_prefix="$ARTIFACT_PREFIX" \
    -dict="${bin##*/}.dict" \
    -print_final_stats=1 \
    "$@"
}
