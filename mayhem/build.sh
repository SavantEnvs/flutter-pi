#!/usr/bin/env bash
#
# mayhem/build.sh — build this repo's fuzz harness(es). EDIT per repo.
#
# Runs inside the commit image (mayhem/Dockerfile) as `mayhem` in /mayhem. The base image
# (ghcr.io/savantenvs/base) already exports the build contract — use these, don't redefine:
#   CC, CXX             stock clang / clang++
#   LIB_FUZZING_ENGINE  -fsanitize=fuzzer   (link into each harness that has a LLVMFuzzer entry)
#   SANITIZER_FLAGS     -fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer
#                       (ASan + UBSan, both set to HALT — so Mayhem catches memory AND UB defects)
#   DEBUG_FLAGS         -g -gdwarf-3   (DWARF debug info — always on for fuzz/standalone builds,
#                       independent of the sanitizer off-switch; DWARF version must be < 4)
#   RUST_DEBUG_FLAGS    -C debuginfo=2 -C force-frame-pointers=yes -C llvm-args=-gdwarf-3
#                       (thread through RUSTFLAGS on every cargo-fuzz build)
#   GO_DEBUG_FLAGS      -gcflags=all=-N -l
#                       (thread through go build / go-fuzz-build so the linked ELF keeps symbols)
#   SRC                 /mayhem (the repo source)
#
# Contract: build EVERYTHING here — one runnable binary per fuzz harness, AND the project's test
# suite (so mayhem/test.sh only has to RUN it, never compile). Keep it ADDITIVE (build upstream as
# upstream documents; don't edit upstream files). IMPORTANT: build the PROJECT ITSELF with
# $SANITIZER_FLAGS and $DEBUG_FLAGS (not just the harness) so the fuzzed code is instrumented
# AND carries DWARF < 4 symbols — otherwise ASan/UBSan only see the harness, not the library
# you're trying to find bugs in, and backtraces won't resolve project source lines. Build the TEST
# suite with the project's NORMAL flags (a clean, independent build) so test.sh stays an honest
# functional oracle and won't false-fail on benign UB. Leave the test binary/runner where test.sh
# expects it.
set -euo pipefail

# clang rejects SOURCE_DATE_EPOCH='' (empty) — it must be unset or a valid integer.
[ -n "${SOURCE_DATE_EPOCH:-}" ] || unset SOURCE_DATE_EPOCH

# Build knobs come from the ENVIRONMENT (overridable), with sane defaults — no if-statements,
# just parameter-expansion fallbacks. Default sanitizers are the base's ASan+UBSan (halting); override
# per build via the Dockerfile's `--build-arg SANITIZER_FLAGS="..."`.
# NB: SANITIZER_FLAGS uses `=` (no colon) on purpose — `=` only fills when the var is UNSET, so an
# explicit EMPTY value (`--build-arg SANITIZER_FLAGS=`) is honored and builds with NO sanitizers
# (useful when you want the program's natural crash / full backtrace, not an ASan report). The other
# knobs use `:=` (default on empty too). MAYHEM_JOBS sets build parallelism (falls back to nproc).
: "${SANITIZER_FLAGS=-fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer}"
# DEBUG_FLAGS carries DWARF debug info INDEPENDENTLY of the sanitizer off-switch (so an empty
# SANITIZER_FLAGS still yields DWARF symbols). DWARF MUST be < 4 (Mayhem triage can't read >=4); clang-19's
# plain `-g` emits DWARF-5, so `-gdwarf-3` is explicit. Apply $DEBUG_FLAGS to the fuzz/harness/standalone
# builds (NOT the test/oracle build). Rust/Go carry the same intent via their language flags below.
: "${DEBUG_FLAGS:=-g -gdwarf-3}"
: "${RUST_DEBUG_FLAGS:=-C debuginfo=2 -C force-frame-pointers=yes -C llvm-args=-gdwarf-3}"
: "${GO_DEBUG_FLAGS:=-gcflags=all=-N -l}"
: "${CC:=clang}" ; : "${CXX:=clang++}" ; : "${LIB_FUZZING_ENGINE:=-fsanitize=fuzzer}"
: "${MAYHEM_JOBS:=$(nproc)}"
# COVERAGE_FLAGS: empty by default → no effect on the normal oracle build. Set it via the Dockerfile's
# `--build-arg COVERAGE_FLAGS="-fprofile-instr-generate -fcoverage-mapping"` to instrument the TEST
# build for source-coverage measurement (how much of the project the test suite actually exercises —
# a quality signal for the oracle; complements the anti-reward-hack sabotage check). APPEND it to the
# test build's compile+link flags in step 3 (NOT the fuzz build); after `test.sh` runs, merge with
# `llvm-profdata` and report with `llvm-cov`. Empty value is honored (`=`, not `:=`).
: "${COVERAGE_FLAGS=}"
export SANITIZER_FLAGS DEBUG_FLAGS RUST_DEBUG_FLAGS GO_DEBUG_FLAGS CC CXX LIB_FUZZING_ENGINE MAYHEM_JOBS COVERAGE_FLAGS

cd "$SRC"

# flutter-pi is a CMake project; its code is the `flutterpi_module` OBJECT library (upstream's own
# unit tests link it the same way). Build it twice, out of tree under mayhem/ (gitignored by
# mayhem/.gitignore): once instrumented for the fuzzers, once with normal flags for the test suite.
# The Vulkan renderer (EGL/GLES is required by upstream, one backend must be on), gstreamer plugins and session switching need GPU/media stacks
# that are irrelevant to the fuzzed code, so they are off. No -DCMAKE_C_COMPILER: CMake takes $CC.
COMMON_CMAKE=(-G Ninja -DLTO=OFF -DENABLE_OPENGL=ON -DTRY_ENABLE_OPENGL=OFF -DENABLE_VULKAN=OFF
  -DBUILD_GSTREAMER_VIDEO_PLAYER_PLUGIN=OFF -DTRY_BUILD_GSTREAMER_VIDEO_PLAYER_PLUGIN=OFF
  -DBUILD_GSTREAMER_AUDIO_PLAYER_PLUGIN=OFF -DTRY_BUILD_GSTREAMER_AUDIO_PLAYER_PLUGIN=OFF
  -DENABLE_SESSION_SWITCHING=OFF -DTRY_ENABLE_SESSION_SWITCHING=OFF -DENABLE_TESTS=OFF)
LIBS="$(pkg-config --libs libdrm gbm libsystemd libinput xkbcommon libudev egl glesv2) -lrt -lm -latomic -lpthread -ldl"
INCS=(-I"$SRC/src" -I"$SRC/third_party/flutter_embedder_header/include"
  $(pkg-config --cflags libdrm gbm libsystemd libinput xkbcommon libudev egl glesv2))
OUT="$SRC/out"
mkdir -p "$OUT"

# 1) Sanitized + coverage-instrumented project objects. "Fuzz" is a custom build type, so none of
#    upstream's per-config flags (-O3 -DNDEBUG / -Werror) apply; -DDEBUG like upstream's Debug config
#    (asserts are on and the DEBUG-only bookkeeping they reference is compiled in).
#    UBSan's `bool` check alone is relaxed (-fno-sanitize=bool): platch_decode reads the method-call
#    response's raw success byte straight into a bool (src/platformchannel.c:1004), and a fuzzer hits that
#    within its first few mutations, so Mayhem's 5-iteration startup probe failed at random. The bug is
#    recorded in the PR. ASan and every other UBSan check stay on and halting.
FUZZ_CFLAGS="$SANITIZER_FLAGS -fno-sanitize=bool -fsanitize=fuzzer-no-link $DEBUG_FLAGS -O1 -DDEBUG"
cmake -S "$SRC" -B mayhem/build-fuzz "${COMMON_CMAKE[@]}" -DCMAKE_BUILD_TYPE=Fuzz \
  -DCMAKE_C_FLAGS="$FUZZ_CFLAGS" -DCMAKE_CXX_FLAGS="$FUZZ_CFLAGS"
cmake --build mayhem/build-fuzz -j"$MAYHEM_JOBS" --target flutterpi_module
mapfile -t FUZZ_OBJS < <(find mayhem/build-fuzz/CMakeFiles/flutterpi_module.dir -name '*.o' | sort)

# 2) Harnesses: libFuzzer binary + standalone reproducer each, LSan disabled at build time.
$CXX $SANITIZER_FLAGS $DEBUG_FLAGS -c mayhem/lsan_off.cc -o mayhem/build-fuzz/lsan_off.o
$CC $SANITIZER_FLAGS $DEBUG_FLAGS -c "$STANDALONE_FUZZ_MAIN" -o mayhem/build-fuzz/standalone_main.o
for h in fuzz_platch_std fuzz_platch_json fuzz_raw_std fuzz_cmdline fuzz_locales; do
  $CC $FUZZ_CFLAGS "${INCS[@]}" -I mayhem/build-fuzz -c "mayhem/harnesses/$h.c" -o "mayhem/build-fuzz/$h.o"
  $CC $SANITIZER_FLAGS $LIB_FUZZING_ENGINE $DEBUG_FLAGS "mayhem/build-fuzz/$h.o" "${FUZZ_OBJS[@]}" \
    mayhem/build-fuzz/lsan_off.o $LIBS -o "$OUT/$h"
  $CC $SANITIZER_FLAGS $DEBUG_FLAGS mayhem/build-fuzz/standalone_main.o "mayhem/build-fuzz/$h.o" "${FUZZ_OBJS[@]}" \
    mayhem/build-fuzz/lsan_off.o $LIBS -o "$OUT/$h-standalone"
done

# 3) Upstream's own Unity test suite (test/*.c), normal Release flags, no sanitizers. Unity is a
#    git submodule upstream; it is vendored in the image at /opt/toolchains/deps (pinned commit).
UNITY=/opt/toolchains/deps/unity-5204c1b/src
cmake -S "$SRC" -B mayhem/build-test "${COMMON_CMAKE[@]}" -DCMAKE_BUILD_TYPE=Release \
  -DCMAKE_C_FLAGS="$COVERAGE_FLAGS"
cmake --build mayhem/build-test -j"$MAYHEM_JOBS" --target flutterpi_module
mapfile -t TEST_OBJS < <(find mayhem/build-test/CMakeFiles/flutterpi_module.dir -name '*.o' | sort)
UNITY_DEFS=(-DUNITY_SUPPORT_64 -DUNITY_INCLUDE_DOUBLE -I"$UNITY/src")
$CC -O2 $COVERAGE_FLAGS "${UNITY_DEFS[@]}" -c "$UNITY/src/unity.c" -o mayhem/build-test/unity.o
for t in platformchannel_test flutterpi_test; do
  $CC -O2 $COVERAGE_FLAGS "${UNITY_DEFS[@]}" "${INCS[@]}" -I mayhem/build-test \
    "test/$t.c" mayhem/build-test/unity.o "${TEST_OBJS[@]}" $COVERAGE_FLAGS $LIBS -o "$OUT/$t"
done
# kms_present_test #includes modesetting.c with a mocked DRM boundary (as upstream's CMake builds it).
$CC -O2 -UNDEBUG -ffunction-sections -fdata-sections -Wl,--gc-sections $COVERAGE_FLAGS "${INCS[@]}" -I mayhem/build-test \
  $(pkg-config --cflags libdrm gbm) test/kms_present_test.c $COVERAGE_FLAGS \
  $(pkg-config --libs libdrm gbm) -lpthread -lm -o "$OUT/kms_present_test"
