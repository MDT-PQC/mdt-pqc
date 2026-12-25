# Reproducible tests
The baseline-v32 directory preserves the prior core solely to reproduce matched comparisons. No external packages.
- `node benchmark/compare.mjs 2500`: ABBA, each run separate process, sequential 256-byte cycles.
- `node benchmark/pool.mjs 512`: one conversation, 1/2/4 trusted sealing workers; single receiver.
- `node benchmark/memory-replay.mjs`: 200000 live synthetic IDs, repeat each data structure twice.
- `node benchmark/million.mjs 1000000 8`: eight independent conversations, generate a one-time pair per message, full roundtrips, 32-slot batches, rotation each 8192 per worker; audit replays and tampering each 1000 per worker. JSON report sampled every 10 seconds, final status on worker exit. Rotate using independently generated roots; old packet tested after each rotation. In-memory replay. No network, no disk cost.
- `node benchmark/bounded.mjs 1000000 8`: optional tuning of native allocator on Linux, 48 MiB old/12 MiB young V8 generation limit per worker, explicit GC every 8 batches. This is not a total-memory cap. Results file separate.
- Original long load used default configuration (before optional bounded runner flag was added; same default cryptographic path) and overlapped other small test jobs. Short bounded run and short default run also overlapped the long load, so rates are not isolated-system measurements. All timings depend on environment; memory reported as sampled RSS (whole process), V8 heap of last worker samples, not leak proof.
