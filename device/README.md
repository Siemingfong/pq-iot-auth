# Device-side measurements (FIT IoT-LAB M3 nodes)

`lms_bench/` is the RIOT firmware and the scripts used in the paper's device section: LMS/HSS
(RFC 8554) with the Cisco hash-sigs reference implementation on STM32F103 (Cortex-M3, 72 MHz,
64 KB RAM), timing, energy, reload time against aux data, and signing under random power cuts with
a write-ahead or write-behind leaf counter kept in flash. See `lms_bench/README.md`.

`results/` holds the summaries used in the paper; `results/raw/` the serial logs (one line per
measurement, prefixed with the frontend time) and the consumption traces (`.oml`).

| File | FIT IoT-LAB experiment | Content |
|---|---|---|
| m3_hashsigs_timing.csv / _energy.csv | 465584 | 9 parameter sets, hash-sigs SHA-256 |
| m3_riot_timing.csv / _energy.csv | 465583 | same, RIOT SHA-256 |
| m3_v3_aux_timing.csv / _energy.csv | 465627 | reload time against aux data |
| crash_write_ahead.json | 465618 | 150 power cuts, write-ahead counter |
| crash_write_behind.json | 465619 | 93 power cuts, write-behind counter |
| raw/serial_nocut_two_hours_465592.log | 465592 | two hours of signing without cuts (flash wear) |

The experiments were run on the FIT IoT-LAB testbed (C. Adjih et al., "FIT IoT-LAB: A Large Scale
Open Experimental IoT Testbed", IEEE WF-IoT 2015).
