# Q-Secure: slide outline and speaker notes

## Slide 1: Title
- Q-Secure: Securing Digital Trust in the Quantum Era
- Physics-grounded threat detection for teleportation-based Quantum Digital Signatures
- Hackathon problem CH-37
- Team name, members, GitHub and live demo URLs

**Speaker notes:** "We built a QDS threat detector with no machine learning. Every decision it makes follows from
quantum measurement statistics, and its guarantees hold even against an attacker with unlimited computing power."

## Slide 2: The problem
- Shor's algorithm breaks RSA and ECC signatures
- NIST IR 8547: RSA/ECC signatures deprecated after 2030, disallowed after 2035
- Banks, contracts and software updates all depend on signatures
- Post-quantum algorithms are still computational assumptions

**Speaker notes:** Frame the stakes with the bank story: a forged payment instruction is a direct loss. Quantum digital
signatures get their security from physics instead.

## Slide 3: What is QDS?
- Alice distributes random quantum key states to Bob and Charlie in advance
- To sign message m, she reveals the classical description of key m
- Recipients check the revealed key against their own measurement records
- No-cloning and basis hiding mean nobody else can fake those records

**Speaker notes:** Keys are one-time, one key per message bit. Bob must accept genuine signatures, and Charlie must
agree with Bob (transferability).

## Slide 4: Protocol (text diagram)
```
Alice ─Bell pairs─> BellGuard ─fail─> ABORT
            │ pass
Alice teleports key_0, key_1 ─> Bob, Charlie measure in random bases
Alice signs m ─> Bob checks <= s_a ─forward─> Charlie checks <= s_v
```
- Teleportation uses a shared Bell pair plus 2 classical bits (m1, m2)
- Pauli corrections X^m2 Z^m1 restore the state

**Speaker notes:** Point out the two attack surfaces: the Bell pairs (quantum) and the correction bits (classical).
BellGuard watches both.

## Slide 5: BellGuard + detector architecture
- BellGuard: ZZ/XX stabilizer test on |Phi+> catches intercept-resend (25%) and hijack (50%)
- Decoy teleportations catch classical correction-bit tampering, which Bell tests cannot see
- Deterministic layer: unknown session, impersonation, aborted session, malformed key, replay ledger
- Statistical layer: matched-basis error rate vs threshold, binomial p-value, risk 0-100
- PauliPrint: e_Z vs e_X z-test identifies which correction bit was tampered

**Speaker notes:** Every verdict is a 12-field record with a plain-English reason, so it can be audited.

## Slide 6: Two thresholds
- e_max = 5% (honest noise ceiling), e_forge = 25% (insider forgery floor)
- Bob: s_a = e_max + gap/3 = 11.7%
- Charlie: s_v = e_max + 2 gap/3 = 18.3%
- Bob accepts means Charlie accepts; a 25% forgery is above both

**Speaker notes:** Equal thirds give all three failure modes (false reject, forgery, transfer failure) the same
Hoeffding margin of 0.067.

## Slide 7: Attack table
- Forgery: outsider (~50%), insider (~25%), message tamper (~50%)
- Impersonation: identity (deterministic D2), stolen-session key (~50%)
- Replay: same session (deterministic D5), cross-session (~50%)
- Channel: intercept-resend, entanglement hijack, X/Z correction-bit tamper, heavy noise: all ABORT

**Speaker notes:** 13 scenarios in total, including the honest baseline. Each scenario prints a step-by-step log you will see in the demo.

## Slide 8: Results
- 0 / 200 valid signatures falsely rejected
- 100% detection across 12 attack scenarios x 200 trials
- Measured error rates match theory: 2.0% honest, 26.9% insider, 50% outsider
- PauliPrint labels every channel attack correctly, including which bit was tampered
- Full harness runs in about 2.5 s

**Speaker notes:** Mention the fix found during testing: 500 decoys gave about one honest false abort per 200 sessions.
2000 decoys bring that to about 1e-6.

## Slide 9: Security proof summary
- rho_Z = rho_X = I/2: the basis is information-theoretically hidden
- Wrong basis with probability 1/2 gives a random bit, so insider forgery error >= 1/4
- Hoeffding: P(forgery accepted) <= exp(-2N(0.25 - s_v)^2)
- eps = 1e-9 needs N = 2332 matched positions, i.e. L = 4664 per message bit
- Bound does not depend on attacker compute; verification costs O(L)

**Speaker notes:** At the demo L = 2048 the exact binomial forgery acceptance is 1.6e-7. Show the bounds slider.

## Slide 10: Qiskit validation
- 3-qubit circuit: input state, Bell pair, injected Pauli, deferred Bell measurement, corrections
- 4 states x 4 Paulis x 2 measurement bases = 32 cases
- Qiskit Statevector matches the Pauli-frame engine: 32/32 within 1e-9
- Justifies the fast vectorised engine used for Monte Carlo

**Speaker notes:** The fast engine is what makes 2,600 protocol runs take seconds; Qiskit shows it is exact.

## Slide 11: Limitations and future work
- Simulation only; authenticated classical channels assumed
- At most one dishonest party; no symmetrization against repudiation
- Pauli noise model only
- Future: symmetrization, amplitude damping and loss, sequential testing

**Speaker notes:** Say these plainly. Judges respect a clear threat model.

## Slide 12: Live demo plan
- Honest transfer: ACCEPT, ACCEPT
- Insider forgery: REJECT at about 25%
- Classical tamper: ABORT with X-type label
- Replay: instant deterministic REJECT
- Attack harness button and bounds slider

**Speaker notes:** If the network fails, switch to the backup demo video. Run time is 3 minutes.
