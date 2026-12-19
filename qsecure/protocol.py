import uuid
from dataclasses import dataclass, field

import numpy as np

from qsecure import config
from qsecure.bellguard import run_bellguard
from qsecure.channel import ChannelModel, measure, random_states


@dataclass
class Key:
    bases: np.ndarray
    bits: np.ndarray


@dataclass
class Session:
    sid: str
    sender: str
    L: int
    keys: dict = field(default_factory=dict)      # m -> Key
    records: dict = field(default_factory=dict)   # recipient -> m -> (meas_bases, outcomes)
    bell: dict = field(default_factory=dict)      # recipient -> bellguard result
    aborted: bool = False
    abort_reason: str = ""
    abort_recipient: str | None = None


@dataclass
class Signature:
    sender: str
    sid: str
    m: int
    bases: np.ndarray
    bits: np.ndarray


def distribute(sender, channels, L, rng, T=config.T_BELL, D=config.D_DECOY, e_max=config.E_MAX):
    sid = uuid.UUID(bytes=rng.bytes(16), version=4).hex[:8]  # uuid4 drawn from rng, so reproducible
    session = Session(sid=sid, sender=sender, L=L)

    for rcpt, ch in channels.items():
        session.bell[rcpt] = run_bellguard(ch, T, D, e_max, rng)
        if not session.bell[rcpt]["passed"]:
            session.aborted = True
            session.abort_reason = f"BellGuard {rcpt}: {session.bell[rcpt]['reason']}"
            session.abort_recipient = rcpt
            return session

    for m in (0, 1):
        session.keys[m] = Key(*random_states(L, rng))

    for rcpt, ch in channels.items():
        session.records[rcpt] = {}
        for m in (0, 1):
            key = session.keys[m]
            err_x, err_z = ch.teleport_errors(L, rng)
            meas_bases = rng.integers(0, 2, L, dtype=np.uint8)
            outcomes = measure(key.bases, key.bits, err_x, err_z, meas_bases, rng)
            session.records[rcpt][m] = (meas_bases, outcomes)
    return session


def sign(session, m):
    key = session.keys[m]
    return Signature(session.sender, session.sid, m, key.bases.copy(), key.bits.copy())


def forward(sig):
    return sig


if __name__ == "__main__":
    rng = np.random.default_rng(config.SEED)
    ch = ChannelModel(depol=config.DEPOL)
    s = distribute("Alice", {"Bob": ch, "Charlie": ch}, config.L, rng)
    print("sid", s.sid, "aborted", s.aborted)
    for r, recs in s.records.items():
        print(r, {m: (b.shape, o.shape) for m, (b, o) in recs.items()})
