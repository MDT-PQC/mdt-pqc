# Reproducible benchmarks — 4.0 alpha

Node.js 24.24.0, AMD EPYC 9V74, 4 independent workers, synthetic 256-byte messages. Fresh handshake computation included. Packet column does not include handshake/prekey provisioning, network framing or retransmission. RSS is sampled process-wide. CPU % is summed core utilization (100% = one fully utilized core). No head-to-head competitor benchmark. Ultra is legacy v3.3 and has materially different security semantics.

| Profile | Messages | Seconds | msg/s | CPU seconds | CPU % | RSS MiB | bytes/packet | Errors |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| balanced | 10,000 | 0.57 | 17,485 | 2.54 | 444.3 | 153.52 | 345 | 0 |
| performance | 10,000 | 0.50 | 19,876 | 2.35 | 467.4 | 155.61 | 345 | 0 |
| ultra | 10,000 | 8.90 | 1,124 | 36.86 | 414.2 | 179.37 | 4936 | 0 |
| balanced | 1,000,000 | 33.96 | 29,449 | 142.97 | 421.0 | 203.87 | 345 | 0 |
| performance | 1,000,000 | 33.24 | 30,087 | 141.22 | 424.9 | 162.05 | 345 | 0 |

72 tests passed: 48 original + 24 new. No 100M run, 72-hour soak, Rust migration, independent audit or formal verification.
Full measurements in benchmark/*.json.
