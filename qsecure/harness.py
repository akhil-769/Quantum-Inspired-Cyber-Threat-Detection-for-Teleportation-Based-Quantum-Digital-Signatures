import time
from collections import Counter

import numpy as np

from qsecure import config
from qsecure.attacks import SCENARIOS, run_once


def run_scenario(name, trials=config.TRIALS, L=config.L, depol=config.DEPOL, seed=config.SEED):
    lasts, bad = [], 0
    for i in range(trials):
        verdicts = run_once(name, L, depol, seed + i)["verdicts"]
        lasts.append(verdicts[-1])
        if name == "honest":
            bad += any(v["decision"] != "ACCEPT" for v in verdicts)
        else:
            bad += verdicts[-1]["decision"] != "ACCEPT"
    counts = Counter(v["decision"] for v in lasts)
    labels = Counter(v["forensic_label"] for v in lasts)
    return dict(scenario=name, trials=trials,
                detection_rate=None if name == "honest" else bad / trials,
                false_rejection_rate=bad / trials if name == "honest" else None,
                mean_error_rate=float(np.mean([v["error_rate"] for v in lasts])),
                accept=counts["ACCEPT"], reject=counts["REJECT"], abort=counts["ABORT"],
                mean_risk=float(np.mean([v["risk"] for v in lasts])),
                top_label=labels.most_common(1)[0][0])


def run_all(trials=config.TRIALS, L=config.L, depol=config.DEPOL, seed=config.SEED):
    return [run_scenario(name, trials, L, depol, seed) for name in SCENARIOS]


if __name__ == "__main__":
    import pandas as pd

    t0 = time.time()
    df = pd.DataFrame(run_all())
    pd.set_option("display.width", 200)
    print(df.drop(columns="top_label").to_string(index=False))
    print(f"runtime {time.time() - t0:.1f} s")
