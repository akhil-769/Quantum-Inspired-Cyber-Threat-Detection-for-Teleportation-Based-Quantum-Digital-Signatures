import numpy as np

from qsecure import config
from qsecure.channel import ChannelModel, random_states
from qsecure.detector import Ledger, abort_verdict, verify
from qsecure.protocol import Signature, distribute, forward, sign


def _setup(sender, channels, L, rng, sessions, log):
    s = distribute(sender, channels, L, rng)
    sessions[s.sid] = s
    for rcpt, b in s.bell.items():
        log.append(f"BellGuard {rcpt} ({sender} session {s.sid}): e_bell {b['e_bell']:.1%}, "
                   f"decoy {b['e_decoy']:.1%} (Z {b['e_decoy_Z']:.1%} / X {b['e_decoy_X']:.1%}) "
                   f"{'PASS' if b['passed'] else 'ABORT'}")
    if s.aborted:
        log.append(f"Session {s.sid} aborted: {s.abort_reason}")
    return s


def _check(rcpt, sig, sessions, ledger, role, log, verdicts):
    v = verify(rcpt, sig, sessions, ledger, role)
    if v["layer"] == "Statistical":
        op = "<=" if v["decision"] == "ACCEPT" else ">"
        log.append(f"{rcpt} {role}: {v['error_rate']:.1%} {op} {v['threshold']:.1%} {v['decision']}")
    else:
        log.append(f"{rcpt} {role}: {v['decision']} ({v['reason']})")
    verdicts.append(v)
    return v


def _honest_pair(depol):
    ch = ChannelModel(depol=depol)
    return {"Bob": ch, "Charlie": ch}


def honest(L, depol, rng):
    verdicts, log, sessions, ledger = [], [], {}, Ledger()
    s = _setup("Alice", _honest_pair(depol), L, rng, sessions, log)
    if s.aborted:
        return [abort_verdict(s)], log
    m = int(rng.integers(2))
    sig = sign(s, m)
    log.append(f"Alice signs m={m}")
    _check("Bob", sig, sessions, ledger, "accept", log, verdicts)
    log.append("Bob forwards the signature to Charlie")
    _check("Charlie", forward(sig), sessions, ledger, "verify", log, verdicts)
    return verdicts, log


def outsider_forgery(L, depol, rng):
    verdicts, log, sessions, ledger = [], [], {}, Ledger()
    s = _setup("Alice", _honest_pair(depol), L, rng, sessions, log)
    if s.aborted:
        return [abort_verdict(s)], log
    bases, bits = random_states(L, rng)
    log.append("Eve guesses random bases and bits, claims sender Alice with Alice's sid")
    _check("Bob", Signature("Alice", s.sid, 1, bases, bits), sessions, ledger, "accept", log, verdicts)
    return verdicts, log


def insider_forgery(L, depol, rng):
    verdicts, log, sessions, ledger = [], [], {}, Ledger()
    s = _setup("Alice", _honest_pair(depol), L, rng, sessions, log)
    if s.aborted:
        return [abort_verdict(s)], log
    m = int(rng.integers(2))
    log.append(f"Alice signs m={m}")
    _check("Bob", sign(s, m), sessions, ledger, "accept", log, verdicts)
    meas_bases, outcomes = s.records["Bob"][1 - m]
    log.append(f"Bob forges m'={1 - m} from his own measurement records")
    _check("Charlie", Signature("Alice", s.sid, 1 - m, meas_bases, outcomes), sessions, ledger,
           "verify", log, verdicts)
    return verdicts, log


def impersonation_identity(L, depol, rng):
    verdicts, log, sessions, ledger = [], [], {}, Ledger()
    s_eve = _setup("Eve", {"Bob": ChannelModel(depol=depol)}, L, rng, sessions, log)
    if s_eve.aborted:
        return [abort_verdict(s_eve)], log
    key = s_eve.keys[1]
    log.append("Eve signs with her own session but claims sender Alice")
    _check("Bob", Signature("Alice", s_eve.sid, 1, key.bases, key.bits), sessions, ledger,
           "accept", log, verdicts)
    return verdicts, log


def impersonation_key(L, depol, rng):
    verdicts, log, sessions, ledger = [], [], {}, Ledger()
    s = _setup("Alice", _honest_pair(depol), L, rng, sessions, log)
    if s.aborted:
        return [abort_verdict(s)], log
    s_eve = _setup("Eve", {"Bob": ChannelModel(depol=depol)}, L, rng, sessions, log)
    if s_eve.aborted:
        return [abort_verdict(s_eve)], log
    key = s_eve.keys[1]
    log.append("Eve uses Alice's sid but a key from her own session")
    _check("Bob", Signature("Alice", s.sid, 1, key.bases, key.bits), sessions, ledger,
           "accept", log, verdicts)
    return verdicts, log


def replay_same(L, depol, rng):
    verdicts, log, sessions, ledger = [], [], {}, Ledger()
    s = _setup("Alice", _honest_pair(depol), L, rng, sessions, log)
    if s.aborted:
        return [abort_verdict(s)], log
    sig = sign(s, 1)
    log.append("Alice signs m=1")
    _check("Bob", sig, sessions, ledger, "accept", log, verdicts)
    log.append("Eve replays the same signature to Bob")
    _check("Bob", sig, sessions, ledger, "accept", log, verdicts)
    return verdicts, log


def replay_cross(L, depol, rng):
    verdicts, log, sessions, ledger = [], [], {}, Ledger()
    s1 = _setup("Alice", _honest_pair(depol), L, rng, sessions, log)
    if s1.aborted:
        return [abort_verdict(s1)], log
    s2 = _setup("Alice", _honest_pair(depol), L, rng, sessions, log)
    if s2.aborted:
        return [abort_verdict(s2)], log
    sig = sign(s1, 1)
    log.append(f"Alice signs m=1 in session {s1.sid}")
    _check("Bob", sig, sessions, ledger, "accept", log, verdicts)
    log.append(f"Eve re-sends it with session {s2.sid}")
    _check("Bob", Signature("Alice", s2.sid, 1, sig.bases, sig.bits), sessions, ledger,
           "accept", log, verdicts)
    return verdicts, log


def message_tamper(L, depol, rng):
    verdicts, log, sessions, ledger = [], [], {}, Ledger()
    s = _setup("Alice", _honest_pair(depol), L, rng, sessions, log)
    if s.aborted:
        return [abort_verdict(s)], log
    sig = sign(s, 0)
    log.append("Alice signs m=0; Eve flips the message to m=1, key unchanged")
    _check("Bob", Signature(sig.sender, sig.sid, 1, sig.bases, sig.bits), sessions, ledger,
           "accept", log, verdicts)
    return verdicts, log


def _channel_attack(bob_channel, charlie_channel, L, rng):
    verdicts, log, sessions, ledger = [], [], {}, Ledger()
    s = _setup("Alice", {"Bob": bob_channel, "Charlie": charlie_channel}, L, rng, sessions, log)
    if s.aborted:
        return [abort_verdict(s)], log
    sig = sign(s, 1)
    log.append("Alice signs m=1")
    _check("Bob", sig, sessions, ledger, "accept", log, verdicts)
    return verdicts, log


def intercept_resend(L, depol, rng):
    return _channel_attack(ChannelModel(depol=depol, intercept=1.0), ChannelModel(depol=depol), L, rng)


def entanglement_hijack(L, depol, rng):
    return _channel_attack(ChannelModel(depol=depol, hijack=1.0), ChannelModel(depol=depol), L, rng)


def classical_tamper_x(L, depol, rng):
    return _channel_attack(ChannelModel(depol=depol, tamper_x=1.0), ChannelModel(depol=depol), L, rng)


def classical_tamper_z(L, depol, rng):
    return _channel_attack(ChannelModel(depol=depol, tamper_z=1.0), ChannelModel(depol=depol), L, rng)


def heavy_noise(L, depol, rng):
    ch = ChannelModel(depol=0.15)
    return _channel_attack(ch, ch, L, rng)


SCENARIOS = {
    "honest": (honest, "ACCEPT, ACCEPT", "Alice signs, Bob accepts, forwards, Charlie verifies"),
    "outsider_forgery": (outsider_forgery, "REJECT (~50%)", "Eve guesses a key with no quantum data"),
    "insider_forgery": (insider_forgery, "ACCEPT, REJECT (~25%)", "Bob forges the other message from his records"),
    "impersonation_identity": (impersonation_identity, "REJECT (D2)", "Eve claims to be Alice on her own session"),
    "impersonation_key": (impersonation_key, "REJECT (~50%)", "Alice's sid with a key from Eve's session"),
    "replay_same": (replay_same, "ACCEPT, REJECT (D5)", "An accepted signature is sent again"),
    "replay_cross": (replay_cross, "ACCEPT, REJECT (~50%)", "Session 1 signature re-sent under session 2"),
    "message_tamper": (message_tamper, "REJECT (~50%)", "Message bit flipped, key unchanged"),
    "intercept_resend": (intercept_resend, "ABORT", "Eve measures every Bell half sent to Bob"),
    "entanglement_hijack": (entanglement_hijack, "ABORT", "Eve swaps Bob's Bell halves for her own"),
    "classical_tamper_x": (classical_tamper_x, "ABORT (decoys)", "Eve flips correction bit m2 to Bob"),
    "classical_tamper_z": (classical_tamper_z, "ABORT (decoys)", "Eve flips correction bit m1 to Bob"),
    "heavy_noise": (heavy_noise, "ABORT", "Channel depolarisation 0.15"),
}


def run_once(name, L=config.L, depol=config.DEPOL, seed=config.SEED):
    func, expected, _ = SCENARIOS[name]
    verdicts, log = func(L, depol, np.random.default_rng(seed))
    return dict(verdicts=verdicts, log=log, expected=expected)


if __name__ == "__main__":
    for name in SCENARIOS:
        r = run_once(name)
        got = ", ".join(f"{v['decision']} {v['error_rate']:.1%}" for v in r["verdicts"])
        print(f"{name:<24} expected {r['expected']:<20} got {got}")
