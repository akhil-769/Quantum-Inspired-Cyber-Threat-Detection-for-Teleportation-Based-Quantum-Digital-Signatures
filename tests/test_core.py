import numpy as np
import pytest

from qsecure import config
from qsecure.channel import ChannelModel, random_states
from qsecure.detector import Ledger, verify
from qsecure.protocol import Signature, distribute, sign


def honest_session(seed, depol=config.DEPOL, e_max=config.E_MAX):
    rng = np.random.default_rng(seed)
    ch = ChannelModel(depol=depol)
    return distribute("Alice", {"Bob": ch, "Charlie": ch}, config.L, rng, e_max=e_max), rng


def test_noiseless_honest_strict():
    for i in range(100):
        s, rng = honest_session(config.SEED + i, depol=0.0, e_max=0.0)
        v = verify("Bob", sign(s, int(rng.integers(2))), {s.sid: s}, Ledger(), "accept", e_max=0.0)
        assert v["mismatches"] == 0 and v["decision"] == "ACCEPT"


def test_noisy_honest_zero_false_rejection():
    for i in range(config.TRIALS):
        s, rng = honest_session(config.SEED + i)
        assert not s.aborted
        sessions, ledger = {s.sid: s}, Ledger()
        sig = sign(s, int(rng.integers(2)))
        assert verify("Bob", sig, sessions, ledger, "accept")["decision"] == "ACCEPT"
        assert verify("Charlie", sig, sessions, ledger, "verify")["decision"] == "ACCEPT"


def test_outsider_forgery_rate():
    s, rng = honest_session(config.SEED)
    bases, bits = random_states(config.L, rng)
    v = verify("Bob", Signature("Alice", s.sid, 1, bases, bits), {s.sid: s}, Ledger(), "accept")
    assert v["decision"] == "REJECT" and abs(v["error_rate"] - 0.50) <= 0.03


def test_insider_forgery_rate():
    s, rng = honest_session(config.SEED)
    meas_bases, outcomes = s.records["Bob"][0]
    v = verify("Charlie", Signature("Alice", s.sid, 0, meas_bases, outcomes), {s.sid: s}, Ledger(), "verify")
    assert v["decision"] == "REJECT" and abs(v["error_rate"] - 0.25) <= 0.03


def test_replay_rejected_deterministically():
    s, _ = honest_session(config.SEED)
    sessions, ledger, sig = {s.sid: s}, Ledger(), sign(s, 1)
    assert verify("Bob", sig, sessions, ledger)["decision"] == "ACCEPT"
    v = verify("Bob", sig, sessions, ledger)
    assert v["decision"] == "REJECT" and v["layer"] == "Deterministic"


@pytest.mark.parametrize("attack", [dict(intercept=1.0), dict(hijack=1.0), dict(tamper_x=1.0)])
def test_channel_attacks_abort(attack):
    rng = np.random.default_rng(config.SEED)
    s = distribute("Alice", {"Bob": ChannelModel(depol=config.DEPOL, **attack),
                             "Charlie": ChannelModel(depol=config.DEPOL)}, config.L, rng)
    assert s.aborted


def test_qiskit_validation_all_passed():
    from qsecure.circuit import validate_all
    res = validate_all()
    assert len(res["rows"]) == 32 and res["all_passed"]
