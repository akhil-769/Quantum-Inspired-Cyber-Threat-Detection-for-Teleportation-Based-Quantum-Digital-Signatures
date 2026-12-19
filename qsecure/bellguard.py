import numpy as np

from qsecure import config
from qsecure.channel import BASIS_Z, ChannelModel, measure, random_states


def _rate(k, n):
    return float(k / n) if n else 0.0


def bell_test(channel, T, rng):
    err_x, err_z = channel.pair_errors(T, rng)
    use_zz = rng.integers(0, 2, T).astype(bool)
    # |Phi+> is +1 for ZZ and XX: ZZ fails on an X error, XX fails on a Z error
    n_zz, n_xx = int(use_zz.sum()), int((~use_zz).sum())
    k_zz, k_xx = int(err_x[use_zz].sum()), int(err_z[~use_zz].sum())
    return dict(e_ZZ=_rate(k_zz, n_zz), e_XX=_rate(k_xx, n_xx),
                e_bell=_rate(k_zz + k_xx, T), n_ZZ=n_zz, n_XX=n_xx)


def decoy_test(channel, D, rng):
    bases, bits = random_states(D, rng)
    err_x, err_z = channel.teleport_errors(D, rng)
    meas_bases = rng.integers(0, 2, D, dtype=np.uint8)
    out = measure(bases, bits, err_x, err_z, meas_bases, rng)
    matched = meas_bases == bases
    wrong = matched & (out != bits)
    is_z = bases == BASIS_Z
    n_z, n_x = int((matched & is_z).sum()), int((matched & ~is_z).sum())
    k_z, k_x = int((wrong & is_z).sum()), int((wrong & ~is_z).sum())
    return dict(e_decoy_Z=_rate(k_z, n_z), e_decoy_X=_rate(k_x, n_x),
                e_decoy=_rate(k_z + k_x, n_z + n_x), n_Z=n_z, n_X=n_x)


def run_bellguard(channel, T, D, e_max, rng):
    res = {**bell_test(channel, T, rng), **decoy_test(channel, D, rng)}
    if res["e_bell"] > e_max:
        res["passed"], res["reason"] = False, f"Bell stabilizer error {res['e_bell']:.1%} > {e_max:.1%}"
    elif res["e_decoy"] > e_max:
        res["passed"], res["reason"] = False, f"Decoy teleportation error {res['e_decoy']:.1%} > {e_max:.1%}"
    else:
        res["passed"], res["reason"] = True, "Entanglement and teleportation integrity verified"
    return res


if __name__ == "__main__":
    rng = np.random.default_rng(config.SEED)
    cases = [("honest depol 0.03", ChannelModel(depol=0.03)),
             ("intercept 1.0", ChannelModel(intercept=1.0)),
             ("hijack 1.0", ChannelModel(hijack=1.0)),
             ("tamper_x 1.0", ChannelModel(tamper_x=1.0)),
             ("tamper_z 1.0", ChannelModel(tamper_z=1.0)),
             ("depol 0.15", ChannelModel(depol=0.15))]
    print(f"{'case':<20}{'ZZ':>6}{'XX':>6}{'dec_Z':>7}{'dec_X':>7}  result")
    for name, ch in cases:
        r = run_bellguard(ch, config.T_BELL, config.D_DECOY, config.E_MAX, rng)
        print(f"{name:<20}{r['e_ZZ']:6.1%}{r['e_XX']:6.1%}{r['e_decoy_Z']:7.1%}{r['e_decoy_X']:7.1%}  "
              f"{'PASS' if r['passed'] else 'ABORT'}")
