# Formal verification: candidate models, not completed proofs

Tamarin and ProVerif are not installed in the environment; sources have not
been parsed or checked by either solver. Positive expected outcomes are
hypotheses, not results.

Models deliberately abstract an authenticated setup into fresh ideal session
inputs, leak all local chain/TOTP/epoch inputs to the adversary, and hide the
external seed and output. They use symbolic ideal functions and an ideal
authenticated ciphertext/header binding, not a computational proof of OpenSSL.
One packet per fresh session, receiver consumes its one receive capability.
Tamarin queries: executable trace, secrecy, authenticity, one acceptance.
ProVerif: secrecy, injective correspondence and reachability.
Negative controls disclose the external seed to the attacker; secrecy and
authentication are then expected to fail. Reachability should still hold.
Run ./scripts/formal.sh, inspect every named query including negative controls.
Timeout, unknown, warning, or failure to find a nonvacuous trace is not proof.
The ProVerif reachability query is intentionally expected to be reachable;
read its result according to ProVerif's negated query semantics.

Missing from symbolic models: full dual KEM/signature/ACK handshake, real clock
and expiry, finite TOTP guessability, rate policy, multi-packet ratchet,
compromise timing, interleaving, trust provisioning, IPC and crash/restart.
The security theorem is not a statement about the Rust implementation.
Do not claim parity or superiority to Signal or Apple from these models.

Next verification iteration: encode complete handshake and both signatures,
model separate compromise events and factor oracle access, ratchet and
bounded reordering, expiry with explicit slot-successor facts, then cross-check
implementation traces and publish solver versions, source hashes, transcripts
and counterexamples. Verify executable positive controls before secrecy claims.

References:
- https://tamarin-prover.com/manual/master/book/007_property-specification.html
- https://bblanche.gitlabpages.inria.fr/proverif/
- https://datatracker.ietf.org/doc/html/rfc6238
- https://docs.openssl.org/3.5/man7/EVP_KEM-ML-KEM/
