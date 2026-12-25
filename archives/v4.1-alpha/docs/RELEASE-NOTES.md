# 4.1.0-alpha.1
- Adds directional authenticated on-demand session rekey state machine, generation binding and retry of exact handshake frames.
- Adds independent temporal factor interface and in-process reference provider with time-slot window checks.
- Changes wire domain and magic for 4.1, no fallback; keeps legacy 4.0/Ultra only as separate API and test reference.
- Adds optional negotiated padding buckets, bounded previous generation, stricter clock-skew policy and real TCP loopback test.
- Adds finite model verification and conditional mathematical comparison, not a proof of deployed protocol security.
- Tradeoff: more bandwidth, CPU and memory than 4.0; no equal-security competitor benchmark.
- Rust, audited provider isolation, Tamarin/ProVerif, continuous 72h, distributed recovery and independent audit remain incomplete.
