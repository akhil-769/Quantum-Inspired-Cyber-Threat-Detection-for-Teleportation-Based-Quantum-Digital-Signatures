import numpy as np

from qsecure.bounds import false_reject_bound, forgery_bound, required_L, required_N, transfer_bound


def test_required_N_reference():
    assert 2325 <= required_N(1e-9, 0.2 / 3) <= 2335


def test_required_L_reference():
    L, _ = required_L(1e-9)
    assert abs(L - 4660) <= 10


def test_bounds_monotone_in_N():
    N = np.arange(100, 5000, 100)
    for b in (false_reject_bound(N, 0.117, 0.05), forgery_bound(N, 0.183), transfer_bound(N, 0.117, 0.183)):
        assert np.all(np.diff(b) < 0)
