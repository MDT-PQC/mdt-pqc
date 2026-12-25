# Contributing

Research discussion, threat-model review, reproducible measurements, test vectors and code review are especially welcome once the maintainer confirms license and contribution terms.

1. Identify the version and problem using synthetic data only.
2. Explain which pillar or security property is affected.
3. Run npm test on a supported Node.js 24.x build and include the Node version.
4. For changes to crypto or wire format, update the specification, tests, threat model, and version. Do not silently weaken temporal derivation or signatures.
5. Regenerate the standalone CLI with node scripts/build-standalone.mjs if modular sources change.
6. Do not commit real secrets or private keys. Discuss vulnerabilities privately per SECURITY.md.
7. Reproduce benchmark claims using controlled comparisons; report hardware, iterations, sizes, variance and limitations.

Use issues for research questions, and focused pull requests for proposed changes. The maintainer decides whether to accept changes. Contribution licensing is pending; no contribution rights are implied here.
