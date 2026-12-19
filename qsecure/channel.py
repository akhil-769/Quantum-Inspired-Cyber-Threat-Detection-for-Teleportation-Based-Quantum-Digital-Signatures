from dataclasses import dataclass

import numpy as np

from qsecure import config

BASIS_Z = 0
BASIS_X = 1
# Pauli as (x, z) bits: I=(0,0) X=(1,0) Z=(0,1) Y=(1,1); composition is XOR.


def random_states(n, rng):
    bases = rng.integers(0, 2, n, dtype=np.uint8)
    bits = rng.integers(0, 2, n, dtype=np.uint8)
    return bases, bits


@dataclass
class ChannelModel:
    depol: float = 0.0
    intercept: float = 0.0
    hijack: float = 0.0
    tamper_x: float = 0.0
    tamper_z: float = 0.0

    def pair_errors(self, n, rng):
        err_x = np.zeros(n, dtype=np.uint8)
        err_z = np.zeros(n, dtype=np.uint8)

        # depolarising: X, Y or Z with prob p/3 each
        hit = rng.random(n) < self.depol
        kind = rng.integers(0, 3, n)  # 0=X 1=Y 2=Z
        err_x ^= (hit & (kind <= 1)).astype(np.uint8)
        err_z ^= (hit & (kind >= 1)).astype(np.uint8)

        # intercept-resend: Eve measures in a random basis
        eve = rng.random(n) < self.intercept
        eve_z = rng.integers(0, 2, n).astype(bool)
        coin = rng.integers(0, 2, n).astype(bool)
        err_z ^= (eve & eve_z & coin).astype(np.uint8)
        err_x ^= (eve & ~eve_z & coin).astype(np.uint8)

        # hijack: uniform Pauli
        hj = rng.random(n) < self.hijack
        err_x ^= (hj & rng.integers(0, 2, n).astype(bool)).astype(np.uint8)
        err_z ^= (hj & rng.integers(0, 2, n).astype(bool)).astype(np.uint8)
        return err_x, err_z

    def teleport_errors(self, n, rng):
        err_x, err_z = self.pair_errors(n, rng)
        err_x ^= (rng.random(n) < self.tamper_x).astype(np.uint8)  # m2 flipped
        err_z ^= (rng.random(n) < self.tamper_z).astype(np.uint8)  # m1 flipped
        return err_x, err_z


def measure(state_bases, bits, err_x, err_z, meas_bases, rng):
    flip = np.where(state_bases == BASIS_Z, err_x, err_z)
    random_bits = rng.integers(0, 2, len(bits), dtype=np.uint8)
    return np.where(meas_bases == state_bases, bits ^ flip, random_bits).astype(np.uint8)


if __name__ == "__main__":
    rng = np.random.default_rng(config.SEED)
    n, p = 200_000, 0.03
    bases, bits = random_states(n, rng)
    err_x, err_z = ChannelModel(depol=p).teleport_errors(n, rng)
    meas_bases = rng.integers(0, 2, n, dtype=np.uint8)
    out = measure(bases, bits, err_x, err_z, meas_bases, rng)
    mask = meas_bases == bases
    print(f"matched-basis error {np.mean(out[mask] != bits[mask]):.4f}  theory 2p/3 = {2 * p / 3:.4f}")
