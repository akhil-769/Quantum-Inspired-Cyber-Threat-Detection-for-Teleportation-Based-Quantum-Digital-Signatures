import pytest

from qsecure.attacks import run_once
from qsecure.forensics import label, z_test


def test_z_test_guards():
    assert z_test(0.1, 0, 0.2, 100) == 0.0
    assert z_test(0.0, 100, 0.0, 100) == 0.0
    assert z_test(1.0, 500, 0.0, 500) > 5


def test_label_rules():
    assert label(0.02, 0.02, 500, 500, 0.02, True).startswith("Clean")
    assert label(1.0, 0.0, 500, 500, 0.5, False).startswith("X-type")
    assert label(0.0, 1.0, 500, 500, 0.5, False).startswith("Z-type")
    assert label(0.25, 0.25, 500, 500, 0.25, False).startswith("Partial-knowledge")
    assert label(0.5, 0.5, 500, 500, 0.5, False).startswith("Zero-knowledge")


@pytest.mark.parametrize("name, expected", [
    ("honest", "Clean"),
    ("insider_forgery", "Partial-knowledge"),
    ("outsider_forgery", "Zero-knowledge"),
    ("impersonation_identity", "Identity impersonation"),
    ("replay_same", "Replay attack"),
    ("intercept_resend", "Intercept-resend"),
    ("entanglement_hijack", "Entanglement hijack"),
    ("classical_tamper_x", "X-type"),
    ("classical_tamper_z", "Z-type"),
    ("heavy_noise", "Heavy channel noise"),
])
def test_scenario_labels(name, expected):
    assert run_once(name)["verdicts"][-1]["forensic_label"].startswith(expected)
