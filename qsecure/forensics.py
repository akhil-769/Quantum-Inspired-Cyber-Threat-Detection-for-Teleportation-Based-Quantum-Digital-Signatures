import math

DETERMINISTIC_LABELS = {
    "Unknown session": "Fabricated session: sid was never distributed",
    "Impersonation: sender does not own this session": "Identity impersonation",
    "Session was aborted": "Use of an aborted session",
    "Malformed signature": "Malformed signature: wrong key length",
    "Replay: one-time key already consumed": "Replay attack",
    "Deterministic eigenstate violation": "Pauli eigenstate violation in noiseless mode",
}


def z_test(e1, n1, e2, n2):
    if n1 == 0 or n2 == 0:
        return 0.0
    pooled = (e1 * n1 + e2 * n2) / (n1 + n2)
    var = pooled * (1 - pooled) * (1 / n1 + 1 / n2)
    return 0.0 if var == 0 else (e1 - e2) / math.sqrt(var)


def label(e_Z, e_X, n_Z, n_X, rate, passed):
    z = z_test(e_Z, n_Z, e_X, n_X)
    if passed:
        return "Clean: consistent with channel noise"
    if abs(z) > 5 and e_Z > e_X:
        return "X-type Pauli injection: correction bit m2 tampered"
    if abs(z) > 5 and e_X > e_Z:
        return "Z-type Pauli injection: correction bit m1 tampered"
    if 0.18 <= rate <= 0.35:
        return "Partial-knowledge attack: insider forgery or intercept-resend"
    if rate >= 0.40:
        return "Zero-knowledge attack: outsider forgery, impersonation, tampering, cross-session replay or hijack"
    return "Elevated noise or weak partial attack"


def label_abort(bell):
    z = z_test(bell["e_decoy_Z"], bell["n_Z"], bell["e_decoy_X"], bell["n_X"])
    if abs(z) > 5:
        return label(bell["e_decoy_Z"], bell["e_decoy_X"], bell["n_Z"], bell["n_X"], bell["e_decoy"], False)
    if 0.18 <= bell["e_bell"] <= 0.35:
        return "Intercept-resend: Eve measured the Bell halves"
    if bell["e_bell"] >= 0.40:
        return "Entanglement hijack: Bell pairs replaced"
    return "Heavy channel noise"


if __name__ == "__main__":
    from qsecure.attacks import SCENARIOS, run_once

    for name in SCENARIOS:
        v = run_once(name)["verdicts"][-1]
        print(f"{name:<24} {v['decision']:<7} {v['forensic_label']}")
