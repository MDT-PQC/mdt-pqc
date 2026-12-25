# Conditional mathematical comparison — not a full proof

## 1. TOTP alone
The 6-digit code lies in {0,...,999999}. Maximum entropy log2(10^6) = 19.9316 bits, with minor modulo bias in standard dynamic truncation. A known time step is public, and a secret exposed to an adversary makes OTP computation deterministic. Ideal uniformly random code guessing with one distinct trial succeeds 10^-6; with 10^6 distinct trials it succeeds with certainty. This is not an AES or ML-KEM security estimate. RFC 6238 is an OTP standard, not a confidentiality proof.

## 2. Conditional advantage of an independently protected factor
For the new packet derivation, let X denote the exposed session key-derivation inputs (message-chain value, session-derived TOTP and epoch roots, public authenticated metadata). Let S be an independently uniform 256-bit provider seed not included in X. Let F = HMAC_S(domain, transcript, scope, slot). Let K = HKDF(X || F, public salt, context), with length framing. In the comparison without F, an adversary knowing X can compute the key with probability one.
 
In a restricted leakage game where the adversary learns X but neither S nor F for the target packet, cannot query the protected provider for that target scope, and has no target plaintext or key, reduce the key-guessing game via hybrids:
- Replace the target PRF output F by uniform 256-bit R (cost at most PRF advantage, assuming independent key and no challenge-oracle access).
- Assume HKDF with the unknown independent input R gives a pseudorandom 256-bit key despite public salt/known other inputs (cost the conditional KDF assumption; not a proved theorem about the deployed composition).
- In the ideal uniform-key game, q distinct classical candidate-key guesses succeed with probability at most min(1,q/2^256). Hence illustrative key-guessing upper bound q/2^256 + eps_PRF + eps_KDF. A confidentiality claim additionally needs the relevant AEAD security bound and nonce/key conditions; ideal 128-bit tag guessing bound q/2^128 is a separate game, not the bound for AES-GCM overall.
 
For q=10^6, the ideal-key term is about 8.64e-72. This is **not** a measured security level, a full computational reduction, a quantum bound, or a guarantee of 256-bit protocol strength. The extra factor, not the short TOTP code, creates this conditional distinction. If the reference process is fully compromised, S or a callable factor can be exposed: the separation assumption fails. Existing 4.1 reference implements only the API and temporal policy, NOT a protected environment. Offline expiry only holds if the provider denies target queries, never exposes its seed or cached target outputs, and attacker lacks prior copies; no retroactive un-decryption.

## 3. Bounded policy and overhead
With an honest online transport, fresh KEM exchange is triggered at the next send following min(45 seconds, profile message cap). At most 256/4096 messages per directional generation. Recovery conditional on completed exchange and uncontaminated identities; network attacker can delay/block it. Receiver retains at most one older session, up to 10 seconds after cutover or original expiry. These bounds are policy, not a bound on real attacker success. 
Wire handshake 12,733 bytes total, excluding lower-layer framing/retries. Amortized over fully used cap: 49.74 B/message Balanced, 3.11 B/message Performance. For 256-byte message: 390 B data without padding or 642 B with 512-B bucket. Actual benchmarks include serialized messages but no actual network/disk latency.
 
## 4. Signal and Apple: no unconditional superiority
Signal specifies PQXDH + Triple Ratchet, combining classical and sparse post-quantum ratchets and fresh secrets continuously. Apple PQ3 documents periodic adaptive PQ rekeying, classical ratcheting and formal analysis. Their published designs are much more mature. Our dual ML-DSA/Ed25519 signatures and externally timed factor interface are design distinctions, not proof of superiority. If a competing implementation also uses an independently protected secret or resists the particular state leak, the comparison changes. If attackers control the endpoint, our advantage disappears. A proof of comparative security would need equivalent leakage/adversary and security games, complete protocol models, realistic storage assumptions, review and comparable measurements. No such proof or head-to-head implementation test was performed.

Sources (official): 
- https://signal.org/docs/specifications/doubleratchet/
- https://security.apple.com/blog/imessage-pq3/
- https://www.rfc-editor.org/info/rfc6238/
- https://www.rfc-editor.org/rfc/rfc5869
- https://csrc.nist.gov/pubs/fips/203/final
- https://csrc.nist.gov/pubs/fips/204/final
