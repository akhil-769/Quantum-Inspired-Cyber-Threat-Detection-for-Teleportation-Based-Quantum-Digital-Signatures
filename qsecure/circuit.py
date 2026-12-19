from itertools import product

import numpy as np
from qiskit import QuantumCircuit
from qiskit.quantum_info import Statevector

from qsecure.channel import BASIS_X, BASIS_Z

PAULI_BITS = {"I": (0, 0), "X": (1, 0), "Z": (0, 1), "Y": (1, 1)}
STATE_NAMES = {(BASIS_Z, 0): "|0>", (BASIS_Z, 1): "|1>", (BASIS_X, 0): "|+>", (BASIS_X, 1): "|->"}


def build_circuit(state_basis, bit, pauli, meas_basis):
    qc = QuantumCircuit(3)
    if bit:
        qc.x(0)
    if state_basis == BASIS_X:
        qc.h(0)
    qc.h(1)
    qc.cx(1, 2)
    if pauli != "I":
        getattr(qc, pauli.lower())(2)  # error on Bob's Bell half
    qc.cx(0, 1)  # deferred Bell measurement
    qc.h(0)
    qc.cx(1, 2)  # corrections X^m2, Z^m1
    qc.cz(0, 2)
    if meas_basis == BASIS_X:
        qc.h(2)
    return qc


def simulate(qc):
    return Statevector.from_instruction(qc).probabilities([2])


def predict(state_basis, bit, pauli, meas_basis):
    if meas_basis != state_basis:
        return np.array([0.5, 0.5])
    x, z = PAULI_BITS[pauli]
    outcome = bit ^ (x if state_basis == BASIS_Z else z)
    return np.array([1.0 - outcome, float(outcome)])


def validate_all(tol=1e-9):
    rows = []
    for (sb, bit), pauli, mb in product(STATE_NAMES, PAULI_BITS, (BASIS_Z, BASIS_X)):
        q = simulate(build_circuit(sb, bit, pauli, mb))
        p = predict(sb, bit, pauli, mb)
        rows.append(dict(state=STATE_NAMES[(sb, bit)], pauli=pauli, meas_basis="Z" if mb == BASIS_Z else "X",
                         qiskit_P0=float(q[0]), predicted_P0=float(p[0]),
                         passed=bool(np.allclose(q, p, atol=tol))))
    return dict(rows=rows, all_passed=all(r["passed"] for r in rows))


def circuit_diagram():
    return str(build_circuit(BASIS_X, 0, "I", BASIS_X).draw("text"))


if __name__ == "__main__":
    print(circuit_diagram())
    res = validate_all()
    print(f"{sum(r['passed'] for r in res['rows'])}/{len(res['rows'])} PASSED")
