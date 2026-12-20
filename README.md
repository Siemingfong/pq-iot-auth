# pq-iot-auth

[![arXiv](https://img.shields.io/badge/arXiv-2611.08108-b31b1b.svg)](https://arxiv.org/abs/2611.08108) [![DOI](https://zenodo.org/badge/DOI/10.5281/zenodo.25455432.svg)](https://doi.org/10.5281/zenodo.25455432)

Archived releases: v2.11 [10.5281/zenodo.25455432](https://doi.org/10.5281/zenodo.25455432) (revision after the JISA review); v2.10 [10.5281/zenodo.24046738](https://doi.org/10.5281/zenodo.24046738) (JISA submission); v2.9 [10.5281/zenodo.24046464](https://doi.org/10.5281/zenodo.24046464); v2.8 [10.5281/zenodo.24025066](https://doi.org/10.5281/zenodo.24025066) (first complete release); v2.7 [10.5281/zenodo.24007067](https://doi.org/10.5281/zenodo.24007067); v2.6 [10.5281/zenodo.23998670](https://doi.org/10.5281/zenodo.23998670); v2.5 [10.5281/zenodo.23996908](https://doi.org/10.5281/zenodo.23996908); v2.4 [10.5281/zenodo.23995262](https://doi.org/10.5281/zenodo.23995262); v2.3 [10.5281/zenodo.23970176](https://doi.org/10.5281/zenodo.23970176) (arXiv v1); v2.2 [10.5281/zenodo.23969084](https://doi.org/10.5281/zenodo.23969084).

Code and data for the article **"End-to-End Post-Quantum Authentication of IoT Data on Ethereum with Stateful Hash-Based Signatures"** (M.-F. Sie, 2026, submitted; preprint [arXiv:2611.08108v2](https://arxiv.org/abs/2611.08108v2). Version 1 of the preprint was titled "Post-Quantum Authentication of IoT Data on Ethereum: Signatures, the Calldata Floor, and Device-Signed Merkle Roots"; earlier releases of this repository belong to that version).

The study measures what post-quantum (PQ) authentication of IoT records costs on Ethereum under the current execution rules (Osaka: EIP-7623 calldata floor, EIP-7825 per-transaction gas cap), for ML-DSA, Falcon and SLH-DSA, with today's Solidity verifiers and with proposed precompiles (EIP-8355, EIP-8052).

## Key results

Gas per record (revised version; device-signed roots compared with ECDSA in the same design):

| Design | ECDSA | ML-DSA-44, precompile | LMS-H10-W4, Solidity (today) |
|---|---:|---:|---:|
| One signature per record, batches of 50 | 13,413 | 112,508 | 322,358 |
| Device-signed roots, leaves posted, k = 1,000 | 1,290 | 1,435 | 1,389 |
| Device-signed roots, leaves posted, k = 100 | 1,385 | 2,832 | 4,212 |
| Device-signed roots, root only, k = 100 | 254 | 1,031 (key on-chain) | 3,359 |

Post-quantum device authentication is deployable today (LMS verified in Solidity) at a premium that device-side batching keeps to a few thousand gas per record.

### v2.11 revision

- **Equal security category.** Grouped by NIST category, LMS verified in Solidity today costs the same as ML-DSA-87 with its draft precompile at category 5 (4,212 vs 4,223 gas per record, k = 100, leaves posted), and less from about 100 records per root: under the EIP-7623 floor, signature verification is absorbed once a root covers about 550 records (closed form in `onchain/costmodel.py`).
- **Security fixes (`PQAnchor6.sol`).** Post-quantum-only registration after setup (PQAnchor5's ECDSA-authorized registration could rebind an honest device's key) and epoch bound to the LMS/HSS leaf index, so a signature from a reused leaf can be anchored at most once. 57 tests against PQAnchor5 and PQAnchor6; at most 0.5 % extra gas.
- **Cost model and design selection.** Model fitted on 17 configurations and validated on 124 held-out transactions (max error 3.6 %); `planner.py` maps a deployment's requirements to scheme, parameters, design and batch size.
- **Device side (FIT IoT-LAB, Cortex-M3).** LMS-H10-W4 signs in 316 ms and 51 mJ; 4 KB of aux data cuts the reload after a reboot from 128 s to 2 s. Under random power cuts, a write-ahead counter in flash never reused a leaf (150 cuts), while write-behind reused leaves after 90 % of the restarts (93 cuts). See `device/`.

## Repository layout

```
onchain/ (v2.11, revision after the JISA review)
  PQAnchor6.sol                 PQAnchor5 + post-quantum-only registration after seal() and epoch = leaf index + 1
  test_pqanchor6.mjs            57 security checks against PQAnchor5 and PQAnchor6 (results13/)
  lms_signer6.py                LMS/HSS signer with backup/restore (rollback simulation)
  pq_gasbench12.mjs             Falcon-1024, SLH-DSA-192s/256s rows for the equal-category table (results12/)
  pq_gasbench13.mjs             exact gas of the leaf-index check, PQAnchor5 vs PQAnchor6 (results13/)
  pq_gasbench14.mjs, lms_signer14.py   cost-model calibration, 17 configurations (results14/)
  costmodel.py, planner.py, planner_figs.py   cost model, floor absorption threshold, design selection
device/
  lms_bench/                    RIOT firmware (Cisco hash-sigs) for FIT IoT-LAB M3 nodes: bench and power-cut modes,
                                flash counter log with a host power-cut test, run and analysis scripts
  results/                      timing, energy, aux, power-cut summaries; raw/ serial logs and consumption traces
```

```
onchain/ (revision)
  PQAnchor2.sol                 device-signed roots with replay-protected messages (chain id, contract,
                                device, epoch, root, count), leaf-free and leaf-posting variants,
                                keys in calldata or on-chain (SSTORE2), PQ-authorized registration
  LMSVerifier.sol               RFC 8554 LMS verifier in Solidity (SHA-256 precompile) + gas Meter
  lms_signer.py                 LMS signing service (hsslms) used by the harness
  pq_gasbench2.mjs              revision experiments (DR-L / DR-0 / DR-0C, registration, max devices)
  validate_exact.mjs            empirical check of the verification-cost substitution
  dr_k1000.mjs                  DR-L at k = 1,000 with 4 devices per transaction
  results2/                     revision results (CSV/JSON)
  PQAnchor5.sol, pq_gasbench7.mjs, pq_gasbench8.mjs, results7/, results8/
                                current (unreleased): in-place Merkle, real P-256, long-lived LMS/HSS,
                                registration/revocation, floor-aware model points
  PQAnchor4.sol, pq_gasbench5.mjs, pq_gasbench6.mjs, enc_fix.mjs, grind_lms.py,
  lms_step_distribution.py, results5/, results6/
                                v2.4: final contract (reordering-tolerant epochs, packed calldata),
                                main tables re-measured, LMS step distribution and grinding
  LMSVerifier3.sol, pq_gasbench4.mjs, test_lms3.mjs, results4/
                                v2.3: LMS n = 24, P-256 and hybrid rows, relaxed-epoch re-run
  PQAnchor3.sol, LMSVerifier2.sol, pq_gasbench3.mjs, pr_warm.mjs, results3/
                                v2.2: replay-protected per-record signatures, LMS-H15 and HSS,
                                worst-case LMS verification
offchain/
  pq_device_bench.py            device-side sign/verify time and sizes (liboqs), root-signing cost
  results/                      measured CSV/JSON
onchain/
  PQAnchor.sol                  anchoring contract: per-record (PR) and device-signed roots (DR)
  pq_gasbench.mjs               transaction harness on an Osaka-rule EVM (EthereumJS)
  make_samples.py               genuine PQ keys/signatures (liboqs) for realistic calldata
  pq_samples.json               samples used in the paper
  reproduce_solidity_verifiers.sh   Foundry reproduction of the ZKNOX verifier gas (Table 1)
  results/                      measured CSV/JSON
figures/
  make_figures.py               Figures 2-4 from the CSV results
  fig1_designs.tex              Figure 1 (TikZ)
  out/                          generated figures (PDF/PNG)
scripts/
  install_liboqs.sh             builds liboqs 0.16.0 + liboqs-python (also for Raspberry Pi OS)
```

## Reproduce

Device side (Python 3.10+):
```sh
./scripts/install_liboqs.sh
cd offchain && python3 pq_device_bench.py --out results      # ~2 min
```

On-chain (Node.js 20+):
```sh
cd onchain
npm install
node pq_gasbench.mjs --out results                          # first version (per-record design), ~10 min
node pq_gasbench2.mjs --out results2                        # revision experiments, ~15 min
node validate_exact.mjs --out results2 && node dr_k1000.mjs --out results2
./reproduce_solidity_verifiers.sh                           # needs Foundry + solc 0.8.25/0.8.30
```

Figures:
```sh
cd figures && python3 make_figures.py --onchain ../onchain/results --onchain2 ../onchain/results2 --offchain ../offchain/results --out out
pdflatex fig1_designs.tex
```

Gas results are deterministic. The harness checks the EIP-7623 pricing formula against the EVM on every PQ transaction (189/189 exact in the published run). Device timings depend on the hardware.

## Device benchmark on ARM64 without hardware

`.github/workflows/device-bench.yml` runs `offchain/pq_device_bench.py` on GitHub-hosted runners
(ARM64 Cobalt 100 / Neoverse N2, and x86-64), free for public repositories: Actions tab ->
`device-bench` -> Run workflow, then download the artifacts. These are server-class ARM cores,
not IoT devices; Cortex-M4 figures are taken from pqm4.

## Notes

- PQ verification in the harness is priced by substitution: the contract calls an empty account with the full EIP-8355 input, so calldata, memory, hashing, registry and anchoring costs are measured; the verification gas of each implementation (reproduced Solidity verifiers or proposed precompile prices) is then added. ECDSA is verified for real with `ecrecover`.
- The ZKNOX Solidity verifiers are third-party, experimental and unaudited; they are not included in this repository and are fetched by `reproduce_solidity_verifiers.sh` at pinned commits.
- `PQAnchor.sol`, `PQAnchor2.sol` and `LMSVerifier.sol` are research code, not audited. `PQAnchor2.sol` uses domain-separated Merkle nodes (leaf = keccak(0x00 || record), node = keccak(0x01 || left || right)).
- LMS is stateful: a device must persist its one-time-key counter before releasing each signature.

## License

MIT (see `LICENSE`). Cite via `CITATION.cff`.
