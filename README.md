# Q-Secure: Securing Digital Trust in the Quantum Era

Physics-grounded, non-ML threat detection for teleportation-based Quantum Digital Signatures (QDS).
It detects forgery, impersonation, replay and channel tampering, and its security guarantees are information-theoretic.

**Live demo:** _<add Streamlit Community Cloud URL here>_

Hackathon problem CH-37, built by **Team Nova** (GITAM University) in an 8-hour hackathon.

| Role | Name | Registration no. |
|---|---|---|
| Team leader | Devulapalli Vasudeva Sai Akhil | 2025335871 |

## The problem

Shor's algorithm breaks RSA and elliptic-curve signatures on a large fault-tolerant quantum computer.
NIST's post-quantum transition plan (NIST IR 8547) deprecates RSA/ECC signatures after 2030 and disallows them after 2035.
Post-quantum algorithms still rest on computational assumptions. Quantum digital signatures instead get their security
from physics. They also need a monitor that can tell honest channel noise apart from an attack.

## Solution overview

Q-Secure simulates a three-party QDS protocol: Alice (head office) signs, Bob (branch) accepts, and Charlie (auditor)
verifies a signature forwarded by Bob. Keys are random Pauli eigenstates (|0>, |1>, |+>, |->) teleported over shared Bell pairs.
Detection has three layers and uses no machine learning:

1. **BellGuard** (before any key is sent): a Bell stabilizer test (XX/ZZ on |Phi+>) certifies the entanglement, and
   decoy teleportations certify the classical correction bits. If either error rate is above e_max, the session aborts.
2. **Deterministic layer**: unknown session, wrong sender, aborted session, malformed key, and replay
   (one-time key ledger). A noiseless-mode Pauli eigenstate violation is also caught here.
3. **Statistical layer**: the error rate on matched bases is compared with two thresholds,
   s_a = 0.117 (Bob) and s_v = 0.183 (Charlie). Anything Bob accepts, Charlie also accepts, and a 25% insider forgery stays above both.

Every verdict reports a one-sided binomial p-value, a 0-100 risk score, and a **PauliPrint** forensic label. The label is
rule-based and comes from the error split by basis: e_Z vs e_X tells X-type from Z-type Pauli injection, and the overall
error rate tells partial-knowledge from zero-knowledge attacks.

## Architecture

```
Alice ──Bell pairs──> BellGuard (ZZ/XX stabilizers + decoy teleportation) ──fail──> ABORT
                          │ pass
                          ▼
Alice teleports key_0, key_1 (L qubits each) ──> Bob, Charlie measure in random bases
                          │
Alice signs m: reveals (bases, bits) of key_m
                          ▼
Bob:     D1-D5 deterministic checks ──> error rate on matched bases <= s_a ? ACCEPT : REJECT
                          │ forward
Charlie: D1-D5 deterministic checks ──> error rate on matched bases <= s_v ? ACCEPT : REJECT
                          │
                  PauliPrint forensic label, p-value, risk score
```

## Modules

| Module | Role |
|---|---|
| `qsecure/config.py` | Parameters: L=2048, T_BELL=1000, D_DECOY=2000, E_MAX=0.05, E_FORGE=0.25, DEPOL=0.03, SEED=42, TRIALS=200 |
| `qsecure/channel.py` | Vectorised Pauli-frame teleportation channel: depolarising noise, intercept-resend, hijack, classical-bit tampering |
| `qsecure/bellguard.py` | Bell stabilizer XX/ZZ test and decoy teleportation check |
| `qsecure/protocol.py` | Session distribution, signing, forwarding |
| `qsecure/detector.py` | Two thresholds, deterministic + statistical verification, p-value, risk, one-time ledger |
| `qsecure/forensics.py` | PauliPrint rule-based attack identification (two-proportion z-test on e_Z vs e_X) |
| `qsecure/attacks.py` | 13 scenarios: 1 honest, 7 signature-level attacks, 5 channel attacks |
| `qsecure/harness.py` | Monte Carlo harness: detection rate, false-rejection rate, labels |
| `qsecure/circuit.py` | Qiskit 3-qubit teleportation circuit that validates the fast Pauli-frame engine |
| `qsecure/bounds.py` | Hoeffding and exact binomial security bounds, required key length, complexity |
| `app.py` | Streamlit dashboard (6 tabs) |
| `prototype/index.html` | Q-Day Attack Theatre: animated browser prototype (classic RSA vs Q-Secure) |

## Run locally

```bash
pip install -r requirements.txt
```

```bash
pytest -q
```

```bash
streamlit run app.py
```

Each module also runs its own self-check, for example `python -m qsecure.harness`.

## Results (200 trials per scenario, L=2048, depol=0.03, seed 42)

| Scenario | Expected | Accept | Reject | Abort | Detection | Mean error | PauliPrint label |
|---|---|---|---|---|---|---|---|
| honest | ACCEPT, ACCEPT | 200 | 0 | 0 | 0 false rejections | 2.0% | Clean: consistent with channel noise |
| outsider_forgery | REJECT (~50%) | 0 | 200 | 0 | 100% | 50.0% | Zero-knowledge attack |
| insider_forgery | ACCEPT, REJECT (~25%) | 0 | 200 | 0 | 100% | 26.9% | Partial-knowledge attack |
| impersonation_identity | REJECT (D2) | 0 | 200 | 0 | 100% | - | Identity impersonation |
| impersonation_key | REJECT (~50%) | 0 | 200 | 0 | 100% | 49.9% | Zero-knowledge attack |
| replay_same | ACCEPT, REJECT (D5) | 0 | 200 | 0 | 100% | - | Replay attack |
| replay_cross | ACCEPT, REJECT (~50%) | 0 | 200 | 0 | 100% | 50.2% | Zero-knowledge attack |
| message_tamper | REJECT (~50%) | 0 | 200 | 0 | 100% | 49.9% | Zero-knowledge attack |
| intercept_resend | ABORT | 0 | 0 | 200 | 100% | 26.8% | Intercept-resend: Eve measured the Bell halves |
| entanglement_hijack | ABORT | 0 | 0 | 200 | 100% | 50.7% | Entanglement hijack: Bell pairs replaced |
| classical_tamper_x | ABORT (decoys) | 0 | 0 | 200 | 100% | 49.9% | X-type Pauli injection: correction bit m2 tampered |
| classical_tamper_z | ABORT (decoys) | 0 | 0 | 200 | 100% | 50.1% | Z-type Pauli injection: correction bit m1 tampered |
| heavy_noise | ABORT | 0 | 0 | 200 | 100% | 10.6% | Heavy channel noise |

Counts are for the last verdict in each trial. **0/200 valid signatures were falsely rejected, and 100% of the 2,400 attack trials were detected.**
The whole harness runs in about 2.5 s.

## Security bounds

- Thresholds: gap = E_FORGE - E_MAX = 0.20, s_a = E_MAX + gap/3 = 0.117, s_v = E_MAX + 2 gap/3 = 0.183.
- Hoeffding bounds with N matched positions (about L/2):
  P(false reject) <= exp(-2N(s_a - e_max)^2), P(forgery accepted) <= exp(-2N(0.25 - s_v)^2),
  P(Bob accepts but Charlie rejects) <= exp(-2N(s_v - s_a)^2).
- All three margins are gap/3 = 0.0667, so eps = 1e-9 needs N = 2332 matched positions, i.e. **L = 4664**
  per message bit (plus T + D = 3000 test qubits per recipient).
- At the demo setting L = 2048 (N ≈ 1024), the Hoeffding forgery bound is 1.1e-4, and the exact binomial
  probability of accepting a 25% insider forgery is 1.6e-7.
- Why 25% is a floor: averaged over the bit, the key states give rho_Z = rho_X = I/2, so no measurement can reveal the
  basis. A recipient measuring in the wrong basis (probability 1/2) holds a random bit, so an insider's forgery is wrong
  on at least 1/4 of the positions the verifier checks. An outsider is wrong on 1/2. This bound holds for adversaries with
  unbounded computing power.
- Complexity per message bit: 2 keys x 2 recipients x L teleportations + (T + D) test pairs per recipient,
  2 classical bits per teleportation, and O(L) verification.

## Qiskit validation

`qsecure/circuit.py` builds the 3-qubit teleportation circuit (Bell pair, injected Pauli on Bob's half, deferred Bell
measurement, X/Z corrections) and compares Qiskit `Statevector` probabilities with the Pauli-frame prediction for
4 states x 4 Paulis x 2 measurement bases: **32/32 cases pass** within 1e-9.

## Limitations

- Simulation only: no hardware or photonic losses.
- Assumes authenticated classical channels.
- Assumes at most one dishonest party.
- No symmetrization step, so a dishonest Alice could try repudiation.
- The noise model is Pauli (depolarising) only.

## Future work

- Symmetrization (recipients exchange part of their records) for non-repudiation.
- More realistic noise, such as amplitude damping and loss.
- Sequential testing to stop verification early when the evidence is overwhelming.

## Prototype: Q-Day Attack Theatre

[`prototype/index.html`](prototype/index.html) is a single-file animated story that runs in any browser, offline, with no install.
Download it and double-click to open it.

- **Classic Trust (RSA)** mode: Alice signs a payment order with RSA. On Q-Day, Eve factors the (toy) key live, rebuilds the
  private key, and a forged Rs 50,00,000 order is accepted. It also shows "harvest now, decrypt later".
- **Q-Secure (Quantum)** mode: entangled pairs, the BellGuard check, teleportation and checking against notes. Then six attacks
  (interception, Shor, guessing, insider forgery, replay, correction-bit tampering) are all blocked.
- Controls: Play/Pause, Next Step, Reset, speed, and Simple or Technical captions. Keys: Space, the right arrow, R, 1 and 2.
- A verdict table compares both modes. Self-tests run on load (see the browser console).

The prototype uses its own seeded JavaScript copy of the Pauli-frame simulator, so its numbers are illustrative. The Python package
and its tests are the reference implementation.

## Documentation

- [`docs/Q-Secure_Code_Guide.pdf`](docs/Q-Secure_Code_Guide.pdf): every file and every line of code explained, how to use the
  repository, the physics in plain words, a function index and likely judge questions.
- [`docs/slides_outline.md`](docs/slides_outline.md): slide text and speaker notes for the presentation.
- The test suite (`pytest -q`) covers the channel, detector, forensics labels, Qiskit validation and the security bounds.

## AI tools used

Claude Code (Anthropic) was used as a pair programmer to scaffold modules, write tests and docs, and debug.
The team specified the protocol, the threat model, the thresholds and the acceptance criteria, then reviewed and ran
every self-check and test.

## Acknowledgements

Built with [Qiskit](https://www.ibm.com/quantum/qiskit), [Streamlit](https://streamlit.io),
[NumPy](https://numpy.org), [SciPy](https://scipy.org), [pandas](https://pandas.pydata.org) and
[Altair](https://altair-viz.github.io).
