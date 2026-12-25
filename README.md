# MDT-PQC
**Multidimensional Temporal Post-Quantum Cryptography**

Research project created by Fernando (Nando) Bueno — [@SkylineNando](https://github.com/SkylineNando).

> **Experimental research prototype.** Not independently audited, certified, or formally proven. Do not use for sensitive production communications.

## Research objectives

- Hybrid per-message ML-KEM-768 and X25519 key encapsulation.
- Independent temporal secrets, RFC 6238 TOTP (SHA-256), a full HMAC binding and contextual HKDF-SHA256.
- AES-256-GCM authenticated encryption, replay protection, temporal validity and dual ML-DSA-65 + Ed25519 signatures in the 3.x implementation.
- Certified one-time prekeys and bounded parallel processing in 3.3.

## Version history / Histórico de versões

| Version | Research milestone |
|---|---|
| 3.0.0 | First official MDT-PQC version: native post-quantum primitives with TOTP integrated into key derivation. |
| 3.1.0 | Parallel processing and one-million-message benchmark. |
| 3.2.0 | Independent temporal roots, coordinated rotation and certified one-time prekeys. |
| 3.3.0 | Batched Merkle-authenticated prekeys, bounded parallel sealing and replay-cache improvements. |

### Standalone implementations (published)

- [3.0.0](standalone-v3.0.0.mjs)
- [3.1.0](standalone-v3.1.0.mjs)
- [3.2.0](standalone-v3.2.0.mjs)
- [3.3.0](standalone-v3.3.0.mjs)

Run the latest standalone with Node.js 24.7+:

```sh
node standalone-v3.3.0.mjs "Hello MDT-PQC"
```

The full official 3.x archives and benchmark evidence are in [archives/](archives/). The latest modular source, test suite, UI and technical documentation are in [current/](current/). The standalone files do not include the full test suites or UI. Original package checksums are in [archives/SHA256SUMS.txt](archives/SHA256SUMS.txt).

## Recorded v3.3 benchmark

In a local Node.js 24.24.0 benchmark on AMD EPYC 9V74, 8 independent conversations processed 1,000,000 synthetic 256-byte messages in 480.25 seconds (~2,082 messages/s). The run rejected 1,000 replay attempts, 1,000 tampered packets and 120 stale-generation packets; 48 automated regression tests passed. Peak sampled RSS was 3.98 GiB. The memory-tuned profile was tested separately on 32,000 messages only. These results are not an independent security audit or proof of superiority to other protocols.

## Português

O MDT-PQC é um projeto de pesquisa experimental sobre criptografia híbrida pós-quântica com derivação temporal. O TOTP permanece integrado à derivação de chave. A versão 3.3 introduz lotes de prekeys certificadas por árvore de Merkle e workers de cifragem paralela. A expiração é uma política de aceitação, não destruição de cópias de ciphertext. O sigilo futuro depende da eliminação de segredos efêmeros; não há garantia de recuperação pós-comprometimento.

## Security / Segurança

Underlying algorithms include [FIPS 203 (ML-KEM)](https://csrc.nist.gov/pubs/fips/203/final), [FIPS 204 (ML-DSA)](https://csrc.nist.gov/pubs/fips/204/final), [RFC 6238 (TOTP)](https://www.rfc-editor.org/rfc/rfc6238) and [RFC 5869 (HKDF)](https://www.rfc-editor.org/rfc/rfc5869). Use of standardized primitives does not constitute certification of this composition.

Please report suspected vulnerabilities privately to the maintainer. No production-security claim is made.

## License

Copyright 2026 Fernando Bueno (SkylineNando). Original MDT-PQC code is licensed under [Apache License 2.0](LICENSE). Third-party material remains subject to its applicable notices and licenses. Historical ZIP packages are preserved unchanged; this repository-level licensing decision supersedes pending-license statements for original MDT-PQC code.

## Releases and continuous integration

[Research releases](https://github.com/MDT-PQC/mdt-pqc/releases) preserve the original version-specific archives. [GitHub Actions](https://github.com/MDT-PQC/mdt-pqc/actions) runs the current regression suite on Node.js 24 for pushes and pull requests to main, and can be run manually. The million-message benchmark is separate.


## MDT-PQC 4.0.0-alpha.1 — Research preview

The [v4-alpha/](v4-alpha/) experimental implementation preserves the 3.3 Ultra profile and adds bounded, authenticated Balanced and Performance sessions using ML-KEM-768 + X25519, independent temporal secrets with TOTP and full HMAC binding, contextual HKDF and AES-256-GCM with replay protection. Session profiles trade per-message encapsulation for periodic explicit rekeying; they do not provide identical guarantees to Ultra.

Local tests: 72/72 passed, including 5,000 malformed-input mutations. A synthetic 256-byte, 4-worker, one-million-message Performance run completed in 33.24 s (~30,087 messages/s), with 162.05 MiB peak sampled RSS and zero processing failures. No network or persistence was benchmarked. See [benchmark methodology and results](v4-alpha/docs/BENCHMARKS.md), [security limitations](v4-alpha/docs/SECURITY.md), and [specification](v4-alpha/docs/SPECIFICATION.md).

The alpha is not independently audited and is not suitable for sensitive production use. Formal verification, distributed post-compromise recovery, and longer endurance testing remain open work.


## MDT-PQC 4.1.0-alpha.1 and 4.2.0-alpha.1 — Research previews

| Version | Research milestone | Source | Release |
|---|---|---|---|
| 4.1.0-alpha.1 | Directional session renewal, temporal factor interface, ratchet and bounded reordering; 97 local regression tests passed. | [4.1 code and evidence](archives/v4.1-alpha/) | [Release](https://github.com/MDT-PQC/mdt-pqc/releases/tag/v4.1.0-alpha.1) |
| 4.2.0-alpha.1 | Rust research core, OpenSSL 3.5 C backend, isolated extra temporal factor, candidate Tamarin/ProVerif models. | [4.2 code and evidence](archives/MDT-PQC-v4.2.0-alpha.1/) | [Release](https://github.com/MDT-PQC/mdt-pqc/releases/tag/v4.2.0-alpha.1) |

Both preserve the four research pillars: real hybrid encapsulation, TOTP-integrated temporal derivation, contextual HKDF-SHA256, and authenticated AES-256-GCM. The session profiles encapsulate at rekey, not on every packet. The releases point to archival repository snapshots; version-specific source directories and checksums are included. No production security claim is made.

[Separate GitHub Actions research CI](https://github.com/MDT-PQC/mdt-pqc/actions/workflows/ci-v41-v42-alpha.yml) checks 4.1 and builds/tests 4.2. Candidate formal models remain unproved until solver results are independently checked; 4.2 has no recorded million-message or 72-hour benchmark. Review the release notes and evidence before drawing conclusions.
