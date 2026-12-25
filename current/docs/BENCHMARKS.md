# Benchmarks — MDT-PQC 3.3.0
Node v24.24.0, AMD EPYC 9V74, available parallelism 9, 256-byte ASCII plaintext. Real native KEM, both signatures, mandatory TOTP and full HMACs, actual issue / seal / open. No network delivery latency. Replay in memory. All short tests overlapped a long 8-worker load job; timings are measurements under contention, not isolated-machine maxima. Raw reports in benchmark/*.json. Throughput measured per completed round-trip, not simply AES.

## Matched v3.2 to v3.3 (2 x 2500 messages per version)
ABBA separate Node processes, same 256-byte text and context length (9), GC before and after. V3.2 per-message certificate; v3.3 batch up to 32. Initial test run does not rotate.
| Metric | 3.2 | 3.3 | Change |
|---|---:|---:|---:|
| messages/s mean of two runs | 142.58 | 251.86 | +76.65% |
| CPU ms / message | 5.757 | 3.505 | -39.12% |
| cert amortized bytes / message | 4730 | 1368.76 | -71.06% |
| packet bytes / message (256-byte body) | 4936 | 4936 | unchanged |
| total bytes / message | 9666 | 6304.76 | -34.77% |
| peak RSS MiB mean | 69.25 | 82.46 | +19.07% |

Individual 32-key vector certificate is 43,761 bytes for context length 9; charge 1,367.53 bytes per message with all 32 slots used. Single-slot cert is 4,763 bytes for context length 9 (slightly *larger* than 3.2). Amortization requires utilizing slots; full vector overhead, unused slots and network not modeled. No removal of per-message signatures. End-to-end RSS did not decrease in the matched profile.

## Replay heap microbenchmark
200,000 synthetic live IDs and explicit GC, two independent processes per version, same ID shape:
| | 3.2 heap | 3.3 heap |
|---|---:|---:|
| Mean retained heap delta (MiB) | 89.91 | 77.67 |
| Replays rejected each repetition | 100 | 100 |
Reduction 13.62% for this data structure only. Not total RSS.

## Single conversation, actual central reservation pool
512 messages per run, 32 per batch. Parent verifies/reserves; workers seal in parallel; single receiver opens. Includes worker startup and sequential issue/open phases. Sampled RSS may include prior worker initialization from same process.
| Workers | roundtrips/s | seal stage messages/s | sampled peak RSS MiB |
|---:|---:|---:|---:|
| 1 | 106.52 | 146.70 | 92.44 |
| 2 | 134.79 | 231.10 | 129.73 |
| 4 | 181.23 | 374.76 | 178.13 |

## Eight independent conversations: short memory profile comparison
32,000 completed round trips per configuration, 32-key batches, same shapes and zero pending prekeys at end, each 32 replay and 32 tamper checks rejected. Both runs under concurrent load, sequentially (not randomized). Bounded profile: Linux MALLOC_ARENA_MAX=2, 48 MiB old and 12 MiB young V8 generation limits per worker, explicit GC every 8 batches. No cryptographic changes.
| | Default | Memory-tuned |
|---|---:|---:|
| Time (s) | 34.97 | 43.27 |
| Rate (msg/s) | 915.04 | 739.59 |
| Peak sampled RSS MiB | 298.38 | 253.90 |
| Last sampled sum of worker heaps MiB | 114.77 | 87.21 |
Measured peak RSS reduction 14.91%, elapsed time increased 23.72%. This short test has no rotations (4k per worker below threshold), does not establish a million-message memory bound.

## One million full message round-trips
**Completed — 1,000,000 valid messages; zero mismatches or worker failures.** All 8 workers exited normally. Eight independent conversations, 125,000 cycles per worker, 256-byte payload, context 8 bytes, up to 32 prekeys per batch, 8192-message rotation interval.
| Metric | Observed |
|---|---:|
| Wall time | 480.25 s |
| Mean round-trip throughput | 2082.24 msg/s |
| CPU time (sum over threads) | 3419.10 s |
| CPU time/message | 3.419 ms |
| Mean logical CPU cores | 7.12 of 9 (~79.1% of available parallelism) |
| Peak sampled process RSS | 4079.65 MiB |
| Last process RSS | 2683.52 MiB |
| Last aggregate worker heap samples | 569.92 MiB |
| Certificate batches | 31,256 |
| Certificate bytes | 1,367,521,024 |
| Amortized cert bytes/message | 1367.521 |
| Encrypted packet bytes | 4,935,000,000 |
| Packet bytes/message | 4935 |
| Replays rejected | 1,000 |
| Tampered packets rejected | 1,000 |
| Root rotations / stale packet rejections | 120 / 120 |
| Pending unused prekeys at completed batch boundaries | 0 |

The default profile's resident memory grew substantially, peaking near 4 GiB, then declined as workers exited. This does **not** demonstrate end-to-end memory improvement or absence of leaks. Memory-tuned profile only validated at 32k messages, not at a million. The long test is a parallel test of independent conversations, not one shared conversation handling one million messages; the separate pool run specifically tests same-conversation sealing. The million workload overlapped short benchmarks, so its throughput is not a clean comparison to historical v3.1. Not a 24h soak. Sampled peak RSS may miss spikes; last heap sample sums worker snapshots not simultaneous or post-exit. CPU cores mean = CPU seconds / wall time, per-core 100%. No proof of absence of memory leaks or vulnerabilities. See README for reproducibility.

## Security regressions
The actual test runner passed 48 tests (test-results.txt). Includes RFC 6238 official SHA-256 vectors, independent roots, six-digit OTP contribution with other inputs fixed, both signatures required, altered Merkle leaf/root/order, malformed/trailing inputs, slot reuse, invalid scope and generation, GCM tag failure even with valid signatures, 200 random bit mutations, time expiry/rollback/skew, cache capacity, SQLite replay persistence through receiver restart, parallel queue and reservation bounds, idle-only rotation, key reference lifecycle and AXIOM roundtrip. Local HTTP demo smoke checked two messages from one batch and replay denial; standalone CLI roundtrip also exercised. Tests do not amount to independent audit.
