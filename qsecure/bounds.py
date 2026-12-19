import math

import numpy as np
import pandas as pd
from scipy.stats import binom

from qsecure import config


def false_reject_bound(N, s_a, e_max):
    return np.exp(-2 * N * (s_a - e_max) ** 2)


def forgery_bound(N, s_v, e_f=0.25):
    return np.exp(-2 * N * (e_f - s_v) ** 2)


def transfer_bound(N, s_a, s_v):
    return np.exp(-2 * N * (s_v - s_a) ** 2)


def required_N(eps, margin):
    return math.ceil(math.log(1 / eps) / (2 * margin ** 2))


def required_L(eps, e_max=config.E_MAX, e_f=config.E_FORGE):
    # matched positions are about L/2, so L = 2N; test-qubit overhead is reported separately
    L = 2 * required_N(eps, (e_f - e_max) / 3)
    return L, config.T_BELL + config.D_DECOY


def exact_honest_accept(N, e_h, s):
    return binom.cdf(np.floor(s * N), N, e_h)


def exact_forge_accept(N, e_f, s):
    return binom.cdf(np.floor(s * N), N, e_f)


def tradeoff_curve(N, e_h, e_f, points=200):
    s = np.linspace(0, 0.5, points)
    return pd.DataFrame(dict(s=s, honest_accept=exact_honest_accept(N, e_h, s),
                             forge_accept=exact_forge_accept(N, e_f, s)))


def complexity(L, T, D, k_bits=1):
    pairs = k_bits * (2 * 2 * L + 2 * (T + D))
    return {"bell_pairs_per_message": pairs,
            "classical_bits": 2 * k_bits * (2 * 2 * L + 2 * D),
            "verification_cost": f"O(L) = {L} comparisons per check",
            "forgery_bound_vs_attacker_compute": "independent: information-theoretic, holds for unbounded adversaries"}


def forgery_insight():
    return ("Each key qubit is |0>,|1>,|+> or |-> with equal probability. Averaged over the bit, "
            "rho_Z = rho_X = I/2, so no measurement reveals the basis. A recipient who measures in the "
            "wrong basis (probability 1/2) holds a random bit, and on positions the verifier checks it "
            "is wrong half the time: an insider forgery has error rate at least 1/4, an outsider 1/2. "
            "This bound comes from quantum mechanics, not from computational hardness.")


if __name__ == "__main__":
    from qsecure.detector import design_thresholds

    s_a, s_v = design_thresholds()
    print(f"s_a {s_a:.4f}  s_v {s_v:.4f}")
    margin = (config.E_FORGE - config.E_MAX) / 3
    for eps in (1e-6, 1e-9, 1e-12):
        L, overhead = required_L(eps)
        print(f"eps {eps:.0e}: required N {required_N(eps, margin)}, required L {L} (+{overhead} test qubits per recipient)")
    print(complexity(config.L, config.T_BELL, config.D_DECOY))
