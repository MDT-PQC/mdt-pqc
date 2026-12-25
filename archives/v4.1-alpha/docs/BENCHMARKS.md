# Measured benchmarks — final 4.1 source

Node 24.24.0 / AMD EPYC 9V74; 4 independent worker conversations; 256-byte synthetic payload; fixed logical wall clock and real monotonic clock; in-process encryption/decryption with full handshake computation; no real network/disk in this benchmark. 4.1 serializes handshake and wire envelopes, whereas 4.0 lacks serialized handshake and external factor. RSS sampled, not absolute max; CPU% uses 100%=one core. Results are single runs, not statistical confidence intervals.

| Version/profile | Pad | Messages | Seconds | Msg/s | CPU% | Peak RSS MiB | Data bytes | Failures |
|---|---|---:|---:|---:|---:|---:|---:|---:|
| 4.0 performance | False | 100,000 | 3.89 | 25,706 | 439.8 | 160.17 | 345 | 0 |
| 4.1 performance | False | 100,000 | 4.33 | 23,096 | 451.3 | 167.59 | 390 | 0 |
| 4.1 performance | True | 100,000 | 5.05 | 19,807 | 439.5 | 168.30 | 642 | 0 |
| 4.1 balanced | True | 100,000 | 6.45 | 15,511 | 453.9 | 206.41 | 642 | 0 |
| 4.1 performance | True | 1,000,000 | 45.82 | 21,823 | 423.5 | 241.48 | 642 | 0 |

The 100k Performance no-pad run is 10.2% slower in messages/s than our 4.0 baseline; padded Performance is 22.9% slower. This is a cost of extra operations and framing, not a measured security gain. 4.1 padded million: 248 signed session handshakes, 3.158 additional handshake bytes/message, 194.04 aggregate CPU seconds.

All five JSON logs are in benchmark/. 97/97 automated tests passed (72 inherited + 25 new), including actual TCP loopback, malformed frames, lost handshake confirmations, rekeys and clock/factor window. Bounded state model: 290 states, 3,770 transitions; 3 intentional mutants rejected. These are not proof of security or network-scale performance. No full 100M, 72h or direct competitor benchmark of 4.1.
