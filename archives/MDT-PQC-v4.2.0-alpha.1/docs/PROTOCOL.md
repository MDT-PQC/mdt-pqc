# Design and threat model

## Handshake
Each direction uses a trusted pinned peer identity (ML-DSA-65 + Ed25519),
a separately provisioned channel identifier and monotonically managed generation.
Receiver generates ephemeral ML-KEM-768 and X25519 keys, signs the framed offer
with receiver/sender identities, context, generation, random nonce and timestamp.
Sender checks signature/time/DER sizes and encapsulates both shared secrets,
signs response including offer digest, context and ciphertexts. Receiver consumes
its pending offer by ownership, verifies both signatures and decapsulates.
The transcript digest identifies the session. Shared independent roots (TOTP,
epoch) and the two KEM outputs feed HKDF to create chain, TOTP and epoch secrets.
The acknowledgment additionally requires a service-derived temporal token.
Sender must verify ACK before sending. Offer and confirmation deadlines are
bounded by wall and monotonic clocks. No negotiation or downgrade path.

## Packet
Binary MD42 version 1, 73-byte header: magic (4), version (1), session digest
(32), sequence u32 (4), created milliseconds u64 (8), expires milliseconds u64
(8), length u32 (4), random IV (12); integers big-endian. Ciphertext <= 65536
bytes plus GCM tag 16. Header is AAD. Fixed maximum 256 packets per directional
session, 32 skipped keys, 60-second maximum session age, and rekey_due hint at
45 seconds. No transparent distributed rekey state machine in alpha.
Receiver checks timestamps, session, framing and bounded sequence before AEAD.
Invalid tags do not consume packet keys; replay consumes no new state.
Authenticated skipped keys are erased after use; close clears active keys.
Sender closes if sealing fails after advancing the chain. Caller must serialize
mutations per session; independent sessions can run on separate threads with
thread-local key creation. No parallel speedups measured.

Let T=floor(created_ms/30000), R_i=HMAC(chain_i,domain||message||i),
chain_(i+1)=HMAC(chain_i,domain||next||i). All variable fields use length-prefix
framing. OTP=dynamic-truncate(HMAC-SHA256(totp,T)) mod 10^6 in six ASCII digits.
B=HMAC(totp,domain||totp-full||session||T);
E=HMAC(epoch,domain||epoch||session||T).
F=HMAC(seed_service, frame(service-domain,purpose,session,scope,T)),
where the per-packet scope is the digest of the header and T.
K=HKDF-SHA256(frame(R_i,OTP,B,E,F), salt=hash(header),
info=frame(domain,AEAD,session)).
TOTP itself adds at most log2(1,000,000) ~19.93 bits by guessing a uniform code;
do not sum bit counts or claim 512-bit encryption. B and OTP are correlated.
Conditional advantage is an additional independent secret under a restricted
compromise model, not a stronger primitive or unconditional proof.

## Isolation
Service is a reference Python process, not an HSM. It loads its own shared
32-byte random seed (same on paired peers), checks Linux SO_PEERCRED, has a
bounded fixed request/reply protocol, rate and session registration limits, rejects
clock rollback, only accepts slot current +/-1, and lacks export API. Local
TOTP/HMAC/epoch state remains in Rust; only the *additional* temporal factor
seed is isolated. Provision the service account, group and seed independently
and never store the seed alongside client roots. Use distinct seed per pair,
not a global fleet secret. Each daemon has a single authorized UID; sample
systemd unit is untested. Configure MDT_CLIENT_UID in /etc/mdt-factor/config;
service-owned seed file mode 0600 in a private directory, and runtime group
mdt-client for access. Verify service and socket owner in production integration.

Compromise of an authorized live client allows calling the factor service for
in-window inputs. Service compromise, root access, rollback of OS state, seed
backup exposure or caching returned tokens defeat claimed isolation properties.
Expiry is enforced by honest local state/time, not mathematical destruction
of ciphertext. Seed is static in this alpha; a later seed compromise can
reconstruct historical outputs from public headers. Old chain states must remain
unavailable for conditional forward secrecy. No post-compromise recovery claim;
fresh authenticated handshakes with uncompromised material are necessary.

## Known gaps / release criteria
No wire encoding/parser for handshake structures, no persistent anti-replay
or generation storage, no authenticated provisioning/revocation UX, no complete
bi-directional orchestration, no asynchronous delivery, no metadata hiding,
no audited FFI or service, no guarantee of physical memory erasure. The library
zeroes many secret buffers best-effort; Rust copies, Python immutable objects,
kernel memory, swapping, crash dumps and provider internals can retain copies.
Service registers any session requested by the allowed UID; not an independent
authorization authority. Single serial socket service can cause denial of service.
No performance or timing-side-channel claim. Must complete native compilation,
integration, adversarial formal model, regression, parser fuzzing, sanitizer and
external review before any stable release. Retain 4.1 separately.
