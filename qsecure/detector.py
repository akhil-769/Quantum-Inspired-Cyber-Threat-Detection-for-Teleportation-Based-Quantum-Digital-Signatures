import math

import numpy as np
from scipy.stats import binom

from qsecure import config
from qsecure.channel import BASIS_Z
from qsecure.forensics import DETERMINISTIC_LABELS, label, label_abort


def design_thresholds(e_max=config.E_MAX, e_forge=config.E_FORGE):
    gap = e_forge - e_max
    return e_max + gap / 3, e_max + 2 * gap / 3


class Ledger:
    def __init__(self):
        self.used = set()

    def is_used(self, recipient, sid):
        return (recipient, sid) in self.used

    def mark(self, recipient, sid):
        self.used.add((recipient, sid))


def _verdict(decision, layer, reason, N=0, mismatches=0, error_rate=0.0, threshold=None,
             e_Z=0.0, e_X=0.0, p_value=1.0, risk=0.0, forensic_label=""):
    return dict(decision=decision, layer=layer, reason=reason, N=N, mismatches=mismatches,
                error_rate=error_rate, threshold=threshold, e_Z=e_Z, e_X=e_X,
                p_value=p_value, risk=risk, forensic_label=forensic_label)


def abort_verdict(session):
    b = session.bell.get(session.abort_recipient, {})
    return _verdict("ABORT", "BellGuard", session.abort_reason,
                    error_rate=max(b.get("e_bell", 0.0), b.get("e_decoy", 0.0)),
                    e_Z=b.get("e_decoy_Z", 0.0), e_X=b.get("e_decoy_X", 0.0),
                    p_value=0.0, risk=100.0, forensic_label=label_abort(b) if b else "")


def p_value_risk(k, N, e_max):
    if N == 0:
        return 1.0, 0.0
    e = max(e_max, 1e-12)  # strict mode: any error is impossible under honesty
    logp = binom.logsf(k - 1, N, e)
    return float(math.exp(logp)), float(min(100.0, 5 * (-logp / math.log(10))))


def verify(recipient, sig, sessions, ledger, role="accept", e_max=config.E_MAX):
    det = lambda reason: _verdict("REJECT", "Deterministic", reason, risk=100.0,
                                  forensic_label=DETERMINISTIC_LABELS[reason])
    session = sessions.get(sig.sid)
    if session is None:
        return det("Unknown session")
    if sig.sender != session.sender:
        return det("Impersonation: sender does not own this session")
    if session.aborted:
        return det("Session was aborted")
    if len(sig.bases) != session.L or len(sig.bits) != session.L:
        return det("Malformed signature")
    if ledger.is_used(recipient, sig.sid):
        return det("Replay: one-time key already consumed")

    s_a, s_v = design_thresholds(e_max)
    threshold = s_a if role == "accept" else s_v
    meas_bases, outcomes = session.records[recipient][sig.m]
    mask = meas_bases == sig.bases
    wrong = mask & (outcomes != sig.bits)
    is_z = sig.bases == BASIS_Z
    N, k = int(mask.sum()), int(wrong.sum())
    n_z, n_x = int((mask & is_z).sum()), int((mask & ~is_z).sum())
    error_rate = k / N if N else 1.0
    e_Z = int((wrong & is_z).sum()) / n_z if n_z else 0.0
    e_X = int((wrong & ~is_z).sum()) / n_x if n_x else 0.0
    p_value, risk = p_value_risk(k, N, e_max)
    stats = dict(N=N, mismatches=k, error_rate=error_rate, e_Z=e_Z, e_X=e_X,
                 p_value=p_value, risk=risk)

    if e_max == 0 and k > 0:
        reason = "Deterministic eigenstate violation"
        return _verdict("REJECT", "Deterministic", reason, threshold=threshold,
                        forensic_label=DETERMINISTIC_LABELS[reason], **stats)
    passed = error_rate <= threshold
    stats["forensic_label"] = label(e_Z, e_X, n_z, n_x, error_rate, passed)
    if passed:
        ledger.mark(recipient, sig.sid)
        return _verdict("ACCEPT", "Statistical", "Error rate within threshold",
                        threshold=threshold, **stats)
    return _verdict("REJECT", "Statistical", "Error rate above threshold",
                    threshold=threshold, **stats)


if __name__ == "__main__":
    from qsecure.channel import ChannelModel, random_states
    from qsecure.protocol import Signature, distribute, sign

    rng = np.random.default_rng(config.SEED)
    s_a, s_v = design_thresholds()
    print(f"s_a {s_a:.3f}  s_v {s_v:.3f}")
    ch = ChannelModel(depol=config.DEPOL)
    session = distribute("Alice", {"Bob": ch, "Charlie": ch}, config.L, rng)
    sessions, ledger = {session.sid: session}, Ledger()
    v = verify("Bob", sign(session, 1), sessions, ledger, "accept")
    print("honest ", v["decision"], f"{v['error_rate']:.3f}", f"risk {v['risk']:.1f}")
    bases, bits = random_states(config.L, rng)
    v = verify("Charlie", Signature("Alice", session.sid, 1, bases, bits), sessions, ledger, "verify")
    print("forgery", v["decision"], f"{v['error_rate']:.3f}", f"risk {v['risk']:.1f}")
