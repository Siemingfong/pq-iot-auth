#!/bin/bash
# v3 builds: lms_bench_v3_bench.elf (aux sweep + stack), lms_bench_v3_ahead.elf, lms_bench_v3_behind.elf
set -e
build() { make clean > /dev/null 2>&1 || true
  make "$@" 2>&1 | grep -v 'Avertissement\|avertissement\|^"make"\|GITAMFLAGS' | tail -1; }
build MODE=bench SHA=hashsigs;                    cp bin/iotlab-m3/lms_bench.elf lms_bench_v3_bench.elf
build MODE=crash STRATEGY=ahead  EVERY=16;        cp bin/iotlab-m3/lms_bench.elf lms_bench_v3_ahead.elf
build MODE=crash STRATEGY=behind EVERY=16;        cp bin/iotlab-m3/lms_bench.elf lms_bench_v3_behind.elf
ls -l lms_bench_v3_*.elf
