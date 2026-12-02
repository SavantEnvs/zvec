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

# 0) zvec's third-party code lives in git submodules. The Dockerfile caches each one, at the commit
#    upstream pins, under /opt/toolchains/deps/zvec-thirdparty/src; copy any that are missing (or
#    empty) into the tree. Idempotent and offline.
DEPS=/opt/toolchains/deps/zvec-thirdparty/src
while read -r _sha path _url; do
  if [ -z "$(ls -A "$path" 2>/dev/null)" ]; then
    mkdir -p "$path"
    cp -a "$DEPS/$path/." "$path/"
    chmod -R u+w "$path"
  fi
done < "$SRC/mayhem/submodules.txt"

# Arrow's bundled dependencies come from the tarballs the Dockerfile cached (mayhem/arrow-deps.txt);
# upstream's thirdparty/arrow/CMakeLists.txt keeps a caller's ARROW_<NAME>_URL, so Arrow builds offline.
ARROW_DEPS=/opt/toolchains/deps/arrow-thirdparty
while read -r _sha name file _url; do
  export "ARROW_${name}_URL=file://$ARROW_DEPS/$file"
done < "$SRC/mayhem/arrow-deps.txt"

# zvec's own static libraries are built sanitized; the db library (zvec: collections, the SQL
# filter engine, storage) also builds Arrow, RocksDB, ANTLR and the rest of thirdparty/ with
# upstream's own (uninstrumented) flags. Tests stay configured so the oracle build (step 3) can
# build upstream's gtest binaries.
COMMON_CMAKE=(-DCMAKE_BUILD_TYPE=Release -DBUILD_C_BINDINGS=OFF -DBUILD_PYTHON_BINDINGS=OFF
              -DBUILD_BENCHMARKS=OFF -DBUILD_CPP_EXAMPLES=OFF -DZVEC_ENABLE_LTO=OFF)
LIBS_TARGETS=(zvec_ailego zvec_core zvec)

# 1) The project, sanitized + DWARF 3, with libFuzzer's coverage instrumentation
#    (-fsanitize=fuzzer-no-link) so the fuzzer sees edges inside zvec, not just in the harness.
#    The flags go in CMAKE_<LANG>_FLAGS_RELEASE: upstream's cmake/option.cmake (_AppendFlags in
#    _setup_x86_march) REPLACES CMAKE_C_FLAGS/CMAKE_CXX_FLAGS with "-march=x86-64", so flags passed
#    there never reach a compile line. -DNDEBUG is left out so upstream's asserts stay live.
# UBSan's alignment check is relaxed for zvec's own code: its storage codecs read uint32_t/uint64_t
# arrays straight out of byte buffers (e.g. src/db/index/column/inverted_column/inverted_codec.h:276,
# reinterpret_cast<const uint32_t *>(data + 1)), which fires on every query that touches an inverted
# index. Benign on x86; ASan and every other UBSan check stay on and halting.
PROJECT_SAN="$SANITIZER_FLAGS"
case "$SANITIZER_FLAGS" in *undefined*) PROJECT_SAN="$SANITIZER_FLAGS -fno-sanitize=alignment" ;; esac
FUZZ_COV="-fsanitize=fuzzer-no-link"
case "$LIB_FUZZING_ENGINE" in *fuzzer*) ;; *) FUZZ_COV="" ;; esac
cmake -S . -B build-fuzz "${COMMON_CMAKE[@]}" \
  -DCMAKE_C_FLAGS_RELEASE="-O2 $PROJECT_SAN $FUZZ_COV $DEBUG_FLAGS" \
  -DCMAKE_CXX_FLAGS_RELEASE="-O2 $PROJECT_SAN $FUZZ_COV $DEBUG_FLAGS"
cmake --build build-fuzz -j"$MAYHEM_JOBS" --target "${LIBS_TARGETS[@]}"

# 2) Harnesses: libFuzzer binary + standalone reproducer each.
INC=(-I"$SRC/src/include" -I"$SRC/src")
$CXX $SANITIZER_FLAGS $DEBUG_FLAGS -c "$SRC/mayhem/lsan_off.cc" -o build-fuzz/lsan_off.o
$CC $SANITIZER_FLAGS $DEBUG_FLAGS -c "$STANDALONE_FUZZ_MAIN" -o build-fuzz/standalone_main.o
AILEGO_LIBS=(build-fuzz/lib/libzvec_ailego.a -lpthread -ldl -lrt)
build_harness() {  # name, libs...
  local name="$1"; shift
  $CXX -std=c++17 $SANITIZER_FLAGS $DEBUG_FLAGS $LIB_FUZZING_ENGINE "${INC[@]}" \
    "$SRC/mayhem/harnesses/$name.cc" build-fuzz/lsan_off.o "$@" -o "$SRC/$name"
  $CXX -std=c++17 $SANITIZER_FLAGS $DEBUG_FLAGS "${INC[@]}" \
    "$SRC/mayhem/harnesses/$name.cc" build-fuzz/lsan_off.o build-fuzz/standalone_main.o "$@" \
    -o "$SRC/$name-standalone"
}
build_harness json_fuzzer "${AILEGO_LIBS[@]}"
# zvec_core and zvec_turbo register their index/storage/quantizer factories from static
# initializers, so both archives are linked whole (as upstream's shared libzvec_core does).
CORE_LIBS=(-Wl,--whole-archive build-fuzz/lib/libzvec_core.a build-fuzz/lib/libzvec_turbo.a
           -Wl,--no-whole-archive $(ls build-fuzz/lib/librabitq*.a 2>/dev/null)
           build-fuzz/lib/libzvec_ailego.a -lpthread -ldl -lrt)
build_harness index_file_fuzzer "${CORE_LIBS[@]}"
build_harness index_param_json_fuzzer "${CORE_LIBS[@]}"
# The db library and everything it links: zvec's own archives whole (static factory and
# planner-rule registration), then thirdparty/Arrow archives as a group.
DB_LIBS=(-Wl,--whole-archive build-fuzz/lib/libzvec_core.a build-fuzz/lib/libzvec_turbo.a
         -Wl,--no-whole-archive -Wl,--start-group $(ls build-fuzz/lib/*.a | grep -v -e libzvec_core.a -e libzvec_turbo.a)
         $(find build-fuzz/external -name '*.a' | sort) -Wl,--end-group -lpthread -ldl -lrt)
INC+=(-I"$SRC/build-fuzz/external/usr/local/include")
build_harness filter_query_fuzzer "${DB_LIBS[@]}"
# The collection manifest decoder (ManifestCodec, in the db library).
build_harness manifest_fuzzer "${DB_LIBS[@]}"
# WAL replay through Collection::Open (SegmentImpl::recover -> Doc::deserialize).
build_harness wal_replay_fuzzer "${DB_LIBS[@]}"

# 3) Upstream's own gtest suites for the fuzzed code, NORMAL flags, separate tree.
cmake -S . -B build-tests "${COMMON_CMAKE[@]}" \
  -DCMAKE_C_FLAGS_RELEASE="-O3 -DNDEBUG $COVERAGE_FLAGS" \
  -DCMAKE_CXX_FLAGS_RELEASE="-O3 -DNDEBUG $COVERAGE_FLAGS"
cmake --build build-tests -j"$MAYHEM_JOBS" --target $(cat "$SRC/mayhem/test-targets.txt")
