# MDT-PQC 4.0 — Validation gates (2026-12-25)
This is evidence for the experimental tag v4.0.0-alpha.1, not a stable release.

## 100 million messages
The manual [benchmark workflow](https://github.com/MDT-PQC/mdt-pqc/actions/workflows/benchmark-100m.yml) checks out the alpha tag and runs 100,000,000 full local seal/open operations per profile (Balanced and Performance), four workers, synthetic 256-byte payloads and fixed simulated clock. CPU, RSS, throughput, errors, and handshake counts are exported in JSON and logs. This does not test network transport or storage. [Run #1](https://github.com/MDT-PQC/mdt-pqc/actions/runs/51724697456) was started; final evidence pending.

## Continuous 72-hour soak
On a dedicated trusted machine with Node.js 24.24.0, clone the repository, record `git rev-parse HEAD`, verify the alpha source is unchanged, and run from the root:

```sh
node validation-soak.mjs 72 4 100 soak-results
```

Four persistent workers, two per profile; target 100 messages/s per worker, about 103.68M messages in 72 hours at target rate. Actual count must be read from the report. Real clock and fresh sessions, plaintext verification and periodic replay/tamper rejection, CPU/RSS/worker heap/heartbeat/handshake counters, JSONL every 15 seconds and final JSON. A crash or interruption fails the run. Do not suspend the machine. No secret material is logged. Avoid running as root or using real keys. Do not expose the host as a public self-hosted runner.
Standard GitHub-hosted jobs are limited to 6 hours; 12 separate runs are not a continuous 72-hour process.

Local pilot at 0.02h: 73.225 seconds, 29,184 messages, 16 rejected tamper/replay probes, peak sampled RSS 157.45 MiB, CPU average 10.42% (100% = one core), 62 session handshakes, zero unexpected failures. Node 24.24.0. This is NOT evidence of 72-hour stability.

## Bounded formal checks
```sh
node validation-model-check.mjs
node validation-conformance.mjs
cd v4-alpha && npm test
```
Local results: 260 reachable abstract states, 13,000 transitions, 220 acceptance transitions and 12,260 packet rejection transitions. Three intentional mutations (replay bypass, expiry bypass, commit before authentication) produced counterexamples. Finite cap=5 and skip=2; abstract clock and ideal authentication. No proof of cryptographic confidentiality, full handshake, forward secrecy, post-compromise recovery, or implementation refinement.
Concrete differential test: 20,480 attempts, 4,236 valid accepts, 16,244 expected rejects; no divergence under fixed clock. Regression 72/72 passed.

## Stable release gates
- [ ] Verify both 100M job artifacts and zero unexpected failures.
- [ ] Complete 72 continuous hours on one host; analyze peak and last-half RSS/heap trends, CPU/latency and fail-closed behavior; no unexpected failures and no unbounded growth.
- [ ] Model actual handshake, identities, transcript, KEM combiner and independent temporal roots with Tamarin or ProVerif; obtain non-vacuous secrecy/authentication/forward secrecy results under explicit assumptions, plus replay/expiry and compromise tests. These tools were not installed in the local environment; full symbolic verification is pending.
- [ ] Implement and verify wire transport, key enrollment/revocation, reliable distributed rekey and rollback policy. Test against actual transport and hostile scheduling.
- [ ] Independent cryptographic and implementation audit, side-channel review and remediation. Re-run gates after changes.

TOTP is retained; it is not an independent six-digit encryption key and expiration does not erase captured ciphertext. Do not promote automatically or assert equivalence/superiority to established protocols.
