#!/usr/bin/env bash
# Materialize versioned symbolic candidate models, not a complete protocol proof.
set -euo pipefail
cd "$(dirname "$0")"
mkdir -p formal scripts evidence/formal
cat > 'formal/temporal.spthy' <<'MDT_FORMAL_formal_temporal_spthy'
theory MDT42_Temporal
begin
builtins: symmetric-encryption
functions: factor/3, kdf/1, otp/2, fullmac/2

// Ideal authenticated setup. Deliberately leak all local session inputs.
// One packet per fresh session; the independent factor remains hidden.
rule Setup:
 [ Fr(~sid), Fr(~chain), Fr(~totp), Fr(~epoch), Fr(~seed), Fr(~slot), Fr(~msg) ]
 --[ Secret(~msg) ]->
 [ Sender(~sid,~chain,~totp,~epoch,~seed,~slot,~msg),
   Receiver(~sid,~chain,~totp,~epoch,~seed,~slot),
   Out(<~sid,~chain,~totp,~epoch,~slot>) ]

rule Send:
 let key = kdf(<chain,otp(t,slot),fullmac(t,slot),e,factor(seed,sid,slot)>)
 in
 [ Sender(sid,chain,t,e,seed,slot,msg) ]
 --[ Sent(sid,msg) ]->
 [ Out(<sid,senc(<sid,msg>,key)>) ]

rule Receive:
 let key = kdf(<chain,otp(t,slot),fullmac(t,slot),e,factor(seed,sid,slot)>)
 in
 [ Receiver(sid,chain,t,e,seed,slot),
   In(<sid,senc(<sid,msg>,key)>) ]
 --[ Accepted(sid,msg) ]-> []

lemma executable:
 exists-trace
 "Ex sid m #i #j. Sent(sid,m)@i & Accepted(sid,m)@j & i<j"
lemma secrecy:
 "All m #i. Secret(m)@i ==> not (Ex #j. K(m)@j)"
lemma authenticity:
 "All sid m #j. Accepted(sid,m)@j ==> (Ex #i. Sent(sid,m)@i & i<j)"
lemma one_accept:
 "All sid m n #i #j. Accepted(sid,m)@i & Accepted(sid,n)@j ==> #i=#j"
end
MDT_FORMAL_formal_temporal_spthy
cat > 'formal/temporal-leak.spthy' <<'MDT_FORMAL_formal_temporal_leak_spthy'
theory MDT42_Temporal_Leak
begin
builtins: symmetric-encryption
functions: factor/3, kdf/1, otp/2, fullmac/2

// Ideal authenticated setup. Deliberately leak all local session inputs.
// One packet per fresh session; the independent factor remains hidden.
rule Setup:
 [ Fr(~sid), Fr(~chain), Fr(~totp), Fr(~epoch), Fr(~seed), Fr(~slot), Fr(~msg) ]
 --[ Secret(~msg) ]->
 [ Sender(~sid,~chain,~totp,~epoch,~seed,~slot,~msg),
   Receiver(~sid,~chain,~totp,~epoch,~seed,~slot),
   Out(<~sid,~chain,~totp,~epoch,~seed,~slot>) ]

rule Send:
 let key = kdf(<chain,otp(t,slot),fullmac(t,slot),e,factor(seed,sid,slot)>)
 in
 [ Sender(sid,chain,t,e,seed,slot,msg) ]
 --[ Sent(sid,msg) ]->
 [ Out(<sid,senc(<sid,msg>,key)>) ]

rule Receive:
 let key = kdf(<chain,otp(t,slot),fullmac(t,slot),e,factor(seed,sid,slot)>)
 in
 [ Receiver(sid,chain,t,e,seed,slot),
   In(<sid,senc(<sid,msg>,key)>) ]
 --[ Accepted(sid,msg) ]-> []

lemma executable:
 exists-trace
 "Ex sid m #i #j. Sent(sid,m)@i & Accepted(sid,m)@j & i<j"
lemma secrecy:
 "All m #i. Secret(m)@i ==> not (Ex #j. K(m)@j)"
lemma authenticity:
 "All sid m #j. Accepted(sid,m)@j ==> (Ex #i. Sent(sid,m)@i & i<j)"
lemma one_accept:
 "All sid m n #i #j. Accepted(sid,m)@i & Accepted(sid,n)@j ==> #i=#j"
end
MDT_FORMAL_formal_temporal_leak_spthy
cat > 'formal/temporal-oracle.spthy' <<'MDT_FORMAL_formal_temporal_oracle_spthy'
theory MDT42_Temporal_Oracle
begin
builtins: symmetric-encryption
functions: factor/4, kdf/1, otp/2, fullmac/2

// Ideal authenticated setup. Deliberately leak all local session inputs.
// One packet per fresh session; the independent factor remains hidden.
rule Setup:
 [ Fr(~sid), Fr(~chain), Fr(~totp), Fr(~epoch), Fr(~seed), Fr(~slot), Fr(~scope), Fr(~msg) ]
 --[ Secret(~msg) ]->
 [ Sender(~sid,~chain,~totp,~epoch,~seed,~slot,~scope,~msg),
   Receiver(~sid,~chain,~totp,~epoch,~seed,~slot,~scope),
   !Oracle(~seed,~sid,~slot,~scope), Out(<~sid,~chain,~totp,~epoch,~slot,~scope>) ]

// Authorized client compromise: service will return the scoped token.
rule OracleAccess:
 [ !Oracle(seed,sid,slot,scope), In(<sid,slot,scope>) ]
 --[ OracleQueried(sid) ]-> [ Out(factor(seed,sid,slot,scope)) ]

rule Send:
 let key = kdf(<chain,otp(t,slot),fullmac(t,slot),e,factor(seed,sid,slot,scope)>)
 in
 [ Sender(sid,chain,t,e,seed,slot,scope,msg) ]
 --[ Sent(sid,msg) ]->
 [ Out(<sid,senc(<sid,scope,msg>,key)>) ]

rule Receive:
 let key = kdf(<chain,otp(t,slot),fullmac(t,slot),e,factor(seed,sid,slot,scope)>)
 in
 [ Receiver(sid,chain,t,e,seed,slot,scope),
   In(<sid,senc(<sid,scope,msg>,key)>) ]
 --[ Accepted(sid,msg) ]-> []

lemma executable:
 exists-trace
 "Ex sid m #i #j. Sent(sid,m)@i & Accepted(sid,m)@j & i<j"
lemma secrecy:
 "All m #i. Secret(m)@i ==> not (Ex #j. K(m)@j)"
lemma authenticity:
 "All sid m #j. Accepted(sid,m)@j ==> (Ex #i. Sent(sid,m)@i & i<j)"
lemma one_accept:
 "All sid m n #i #j. Accepted(sid,m)@i & Accepted(sid,n)@j ==> #i=#j"
end
MDT_FORMAL_formal_temporal_oracle_spthy
cat > 'formal/temporal.pv' <<'MDT_FORMAL_formal_temporal_pv'
(* Ideal authenticated setup, one packet per session. Local inputs leaked,
   independent factor seed and output not leaked. Not a full handshake model. *)
free net: channel.
free secret: bitstring [private].
fun otp(bitstring,bitstring): bitstring.
fun fullmac(bitstring,bitstring): bitstring.
fun factor(bitstring,bitstring,bitstring): bitstring.
fun kdf(bitstring,bitstring,bitstring,bitstring,bitstring): bitstring.
fun seal(bitstring,bitstring,bitstring): bitstring.
reduc forall m:bitstring,k:bitstring,a:bitstring; openmsg(seal(m,k,a),k,a) = m.
event sent(bitstring,bitstring).
event accepted(bitstring,bitstring).
query attacker(secret).
query sid:bitstring,m:bitstring; inj-event(accepted(sid,m)) ==> inj-event(sent(sid,m)).
query sid:bitstring,m:bitstring; event(accepted(sid,m)).
process
 ! (new sid:bitstring; new chain:bitstring; new t:bitstring;
    new e:bitstring; new seed:bitstring; new slot:bitstring;
    let key = kdf(chain,otp(t,slot),fullmac(t,slot),e,factor(seed,sid,slot)) in
    out(net,(sid,chain,t,e,slot));
    ( (event sent(sid,secret); out(net,seal(secret,key,sid)))
    | (in(net,c:bitstring); let m = openmsg(c,key,sid) in event accepted(sid,m)) ))
MDT_FORMAL_formal_temporal_pv
cat > 'formal/temporal-leak.pv' <<'MDT_FORMAL_formal_temporal_leak_pv'
(* Ideal authenticated setup, one packet per session. Local inputs leaked,
   independent factor seed and output not leaked. Not a full handshake model. *)
free net: channel.
free secret: bitstring [private].
fun otp(bitstring,bitstring): bitstring.
fun fullmac(bitstring,bitstring): bitstring.
fun factor(bitstring,bitstring,bitstring): bitstring.
fun kdf(bitstring,bitstring,bitstring,bitstring,bitstring): bitstring.
fun seal(bitstring,bitstring,bitstring): bitstring.
reduc forall m:bitstring,k:bitstring,a:bitstring; openmsg(seal(m,k,a),k,a) = m.
event sent(bitstring,bitstring).
event accepted(bitstring,bitstring).
query attacker(secret).
query sid:bitstring,m:bitstring; inj-event(accepted(sid,m)) ==> inj-event(sent(sid,m)).
query sid:bitstring,m:bitstring; event(accepted(sid,m)).
process
 ! (new sid:bitstring; new chain:bitstring; new t:bitstring;
    new e:bitstring; new seed:bitstring; new slot:bitstring;
    let key = kdf(chain,otp(t,slot),fullmac(t,slot),e,factor(seed,sid,slot)) in
    out(net,(sid,chain,t,e,seed,slot));
    ( (event sent(sid,secret); out(net,seal(secret,key,sid)))
    | (in(net,c:bitstring); let m = openmsg(c,key,sid) in event accepted(sid,m)) ))
MDT_FORMAL_formal_temporal_leak_pv
cat > 'formal/temporal-oracle.pv' <<'MDT_FORMAL_formal_temporal_oracle_pv'
(* Ideal authenticated setup, one packet per session. Local inputs leaked,
   seed private; authorized caller can request scoped output. Not a full handshake model. *)
free net: channel.
free secret: bitstring [private].
fun otp(bitstring,bitstring): bitstring.
fun fullmac(bitstring,bitstring): bitstring.
fun factor(bitstring,bitstring,bitstring,bitstring): bitstring.
fun kdf(bitstring,bitstring,bitstring,bitstring,bitstring): bitstring.
fun seal(bitstring,bitstring,bitstring): bitstring.
reduc forall m:bitstring,k:bitstring,a:bitstring; openmsg(seal(m,k,a),k,a) = m.
event sent(bitstring,bitstring).
event accepted(bitstring,bitstring).
query attacker(secret).
query sid:bitstring,m:bitstring; inj-event(accepted(sid,m)) ==> inj-event(sent(sid,m)).
query sid:bitstring,m:bitstring; event(accepted(sid,m)).
process
 ! (new sid:bitstring; new chain:bitstring; new t:bitstring;
    new e:bitstring; new seed:bitstring; new slot:bitstring; new scope:bitstring;
    let key = kdf(chain,otp(t,slot),fullmac(t,slot),e,factor(seed,sid,slot,scope)) in
    out(net,(sid,chain,t,e,slot,scope));
    ( (!in(net, (=sid,=slot,=scope)); out(net,factor(seed,sid,slot,scope)))
    | (event sent(sid,secret); out(net,seal(secret,key,scope)))
    | (in(net,c:bitstring); let m = openmsg(c,key,scope) in event accepted(sid,m)) ))
MDT_FORMAL_formal_temporal_oracle_pv
cat > 'scripts/formal-results.sh' <<'MDT_FORMAL_scripts_formal_results_sh'
#!/usr/bin/env bash
# Run each solver independently. A missing tool, timeout or failed execution is not proof.
set -u
cd "$(dirname "$0")/.."
solver=${1:?tamarin or proverif}
mkdir -p evidence/formal
case "$solver" in
 tamarin) tool=tamarin-prover; ext=spthy;;
 proverif) tool=proverif; ext=pv;;
 *) exit 2;;
esac
command -v "$tool" >/dev/null || { echo "$tool unavailable"; exit 2; }
sha256sum formal/* > "evidence/formal/$solver-models.sha256"
if [[ $solver == tamarin ]]; then "$tool" --version > evidence/formal/tamarin-version.txt 2>&1; else "$tool" -help > evidence/formal/proverif-version.txt 2>&1 || true; fi
fail=0
for model in temporal temporal-leak temporal-oracle; do
 path="formal/$model.$ext"
 log="evidence/formal/$model.$ext.log"
 if [[ $solver == tamarin ]]; then timeout 600 "$tool" --prove "$path" >"$log" 2>&1; else timeout 600 "$tool" "$path" >"$log" 2>&1; fi
 status=$?
 printf '%s exit=%s\n' "$path" "$status" | tee -a "evidence/formal/$solver-exit.txt"
 if [[ $status != 0 ]]; then fail=1; fi
 tail -n 30 "$log"
done
if [[ $fail != 0 ]]; then exit 1; fi
python3 scripts/check-formal.py "$solver"
MDT_FORMAL_scripts_formal_results_sh
cat > 'scripts/check-formal.py' <<'MDT_FORMAL_scripts_check_formal_py'
"""Fail closed if verdict lines are missing, ambiguous or differ from expectations.
Manual inspection of all traces/warnings is required even after this check passes.
"""
import pathlib, re, sys
root=pathlib.Path(__file__).resolve().parents[1]/'evidence/formal'
solver=sys.argv[1]
failed=False
for model in ('temporal','temporal-leak','temporal-oracle'):
    good=model=='temporal'
    if solver=='tamarin':
        lines=(root/f'{model}.spthy.log').read_text().splitlines()
        for lemma,expected in [('executable','verified'),('secrecy','verified' if good else 'falsified'),('authenticity','verified' if good else 'falsified'),('one_accept','verified')]:
            hits=[l for l in lines if re.match(r'^\s*'+lemma+r'\b.*:\s*(verified|falsified)\b',l)]
            ok=len(hits)==1 and re.search(r':\s*'+expected+r'\b',hits[0]) is not None
            print(model,lemma,expected, 'MATCH' if ok else 'MISSING/OTHER')
            failed |= not ok
    elif solver=='proverif':
        lines=(root/f'{model}.pv.log').read_text().splitlines()
        # ProVerif reports reachability queries as negated events; reachable = false.
        results=[l for l in lines if l.startswith('RESULT ')]
        queries=[(lambda l:'attacker(' in l, 'true' if good else 'false'),(lambda l:'inj-event(' in l and '==>' in l,'true' if good else 'false'),(lambda l:'event(accepted(' in l and '==>' not in l,'false')]
        for i,(predicate,expected) in enumerate(queries):
            hits=[l for l in results if predicate(l)]
            ok=len(hits)==1 and re.search(r'\bis '+expected+r'\.',hits[0]) is not None
            print(model,i+1,expected,'MATCH' if ok else 'MISSING/OTHER')
            failed |= not ok
    else: raise SystemExit(2)
raise SystemExit(int(failed))
MDT_FORMAL_scripts_check_formal_py
sha256sum formal/* scripts/* > evidence/formal/model-and-script-hashes.txt
cat > evidence/formal/SCOPE.md <<'MDT_SCOPE'
# MDT-PQC 4.2 formal research (candidate models)
Three symbolic models for each solver: ideal private scoped factor, seed leak,
and authorized-client factor oracle. Positive and negative controls.
These are not full handshake or implementation models. In particular the
ML-KEM/X25519/signatures, real clock and finite TOTP, ratchet, IPC and crash
state are abstracted or omitted. Solver success validates only named queries
under these assumptions. Expected counterexamples are success criteria of the
negative controls; unexpected or missing verdicts must not be claimed as proof.
Record tool versions, exact hashes, full transcripts and analyze warnings.
MDT_SCOPE
