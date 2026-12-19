# lms_bench

LMS/HSS (RFC 8554, SHA-256, n = 32) on FIT IoT-LAB M3 nodes (STM32F103REY, Cortex-M3, 72 MHz,
64 KB RAM), using the Cisco hash-sigs reference implementation (commit 7768828, BSD-style licence in
`hashsigs/license.txt`; only change: `USE_OPENSSL 0` in `hashsigs/sha256.h`, i.e. its portable C SHA-256).

For each parameter set the node measures key generation, loading the working key (what a device
does after every reboot), signing and on-device verification of 32-byte messages, the heap
high-water mark and the main-thread stack use. Times come from `ztimer` (µs) and the DWT cycle
counter (reported when it cannot have wrapped).

## Run on the IoT-LAB frontend

    source /opt/riot.source
    ./build_all.sh            # lms_bench_hashsigs.elf and lms_bench_riot.elf
    nohup ./run_bench.sh lms_bench_riot.elf 60 > run_riot.out 2>&1 &
    nohup ./run_bench.sh lms_bench_hashsigs.elf 60 > run_hashsigs.out 2>&1 &

Two SHA-256 back ends are built: hash-sigs' portable C code and RIOT's `sys/hashes` (through
hash-sigs' `EXT_SHA256_H` hook). The main stack is 16 KB: `hss_generate_working_key` alone has a
10.3 KB frame (gcc `-fstack-usage`), so 8 KB overflows when a key is loaded.

`run_bench.sh` submits the experiment, resets the node, records the serial output with a
frontend timestamp per line, waits for the sweep, copies the consumption trace and prints a summary.
After the sweep the node offers a shell: `list`, `run <index>` (e.g. `run 9` for LMS-H10-W8, whose
key generation takes several minutes), `run all`.

Output lines: `R,config,phase,index,usec,cycles,extra` with phase in sizes, keygen, load, sign,
verify, heap_hw, stack_free; `extra` is the heap high-water mark (keygen, load), the leaf index
(sign) or the verification result (verify).

Functional test on a PC: `make BOARD=native64 && ./bin/native64/lms_bench.elf`.

## v3: aux sweep, stack, and signing under power cuts

    source /opt/riot.source
    ./build_all.sh      # lms_bench_v3_bench.elf, lms_bench_v3_ahead.elf, lms_bench_v3_behind.elf
    nohup ./run_crash.sh lms_bench_v3_ahead.elf  150 120 > crash_ahead.out  2>&1 &
    nohup ./run_crash.sh lms_bench_v3_behind.elf 150 120 > crash_behind.out 2>&1 &
    # afterwards (at most two experiments at a time on IoT-LAB):
    nohup ./run_bench.sh lms_bench_v3_bench.elf 60 > bench_v3.out 2>&1 &

**Bench mode** (`MODE=bench`): reload time of LMS-H10-W4 and HSS-(H10)^2-W4 for aux data of 0, 4 KB
and 12 KB, and the measured peak use of the 16 KB main stack (`SCHED_TEST_STACK`). The v2
configurations remain available from the shell (`list`, `run <index>`).

**Crash mode** (`MODE=crash STRATEGY=ahead|behind EVERY=16`): the node signs continuously with an
HSS-(H10/H5)-W4 key kept in flash (`storage.c`), and `run_crash.sh` cuts and restores its power at
random moments. Both strategies write the counter once per 16 signatures:
write-ahead reserves 16 leaves and persists the bound before releasing a signature from them
(hash-sigs autoreserve); write-behind persists the counter after 16 signatures have been released.
`analyze_crash.py` reports leaf reuse (a leaf signing two different messages), skipped leaves and
flash writes per signature.

`storage.c` keeps the counter in an append-only log over two flash pages: a record is written
body first and magic last and carries a check word, and a full page is only erased after the
newest record is safe on the other page. `test/test_storage.c` checks on the host, with simulated
NOR flash, that the counter never goes back across 18,000 power cuts at random half-word writes
and page erases:

    cd test && gcc -O1 -I. -include fake_flash.h -o t test_storage.c ../storage.c && ./t
