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
| 1.0.0 | Initial proof of concept; simulated KEM, not post-quantum protection. |
| 2.0.0 (AXIOM-PQC) | Native ML-KEM/ML-DSA; experimental removal of TOTP from key derivation. |
| 3.0.0 | Native post-quantum primitives with TOTP restored in key derivation and GitHub research package. |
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

The complete historical archives (including the modular 1.0 and 2.0 projects, full 3.x source trees, and benchmark evidence) are pending upload. The standalone files do not include the full test suites or UI.

## Recorded v3.3 benchmark

In a local Node.js 24.24.0 benchmark on AMD EPYC 9V74, 8 independent conversations processed 1,000,000 synthetic 256-byte messages in 480.25 seconds (~2,082 messages/s). The run rejected 1,000 replay attempts, 1,000 tampered packets and 120 stale-generation packets; 48 automated regression tests passed. Peak sampled RSS was 3.98 GiB. The memory-tuned profile was tested separately on 32,000 messages only. These results are not an independent security audit or proof of superiority to other protocols.

## Português

O MDT-PQC é um projeto de pesquisa experimental sobre criptografia híbrida pós-quântica com derivação temporal. O TOTP permanece integrado à derivação de chave. A versão 3.3 introduz lotes de prekeys certificadas por árvore de Merkle e workers de cifragem paralela. A expiração é uma política de aceitação, não destruição de cópias de ciphertext. O sigilo futuro depende da eliminação de segredos efêmeros; não há garantia de recuperação pós-comprometimento.

## Security / Segurança

Underlying algorithms include [FIPS 203 (ML-KEM)](https://csrc.nist.gov/pubs/fips/203/final), [FIPS 204 (ML-DSA)](https://csrc.nist.gov/pubs/fips/204/final), [RFC 6238 (TOTP)](https://www.rfc-editor.org/rfc/rfc6238) and [RFC 5869 (HKDF)](https://www.rfc-editor.org/rfc/rfc5869). Use of standardized primitives does not constitute certification of this composition.

Please report suspected vulnerabilities privately to the maintainer. No production-security claim is made.

## License

No new open-source license has been selected. Licensing remains pending the author's decision.
