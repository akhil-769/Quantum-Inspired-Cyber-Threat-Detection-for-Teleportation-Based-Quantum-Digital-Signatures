import math
from datetime import datetime

import altair as alt
import pandas as pd
import streamlit as st

from qsecure import config
from qsecure.attacks import SCENARIOS, run_once
from qsecure.detector import design_thresholds
from qsecure.harness import run_all

st.set_page_config(page_title="Q-Secure", layout="wide")
st.title("Q-Secure")
st.subheader("Securing Digital Trust in the Quantum Era")

with st.sidebar:
    st.header("Parameters")
    L = st.slider("Key length L", 512, 8192, config.L, step=512)
    depol = st.slider("Depolarising noise", 0.0, 0.15, config.DEPOL, step=0.01)
    e_max = st.slider("e_max (bounds tab)", 0.01, 0.10, config.E_MAX, step=0.01,
                      help="Used for thresholds and bounds; protocol runs use the configured E_MAX.")
    trials = st.slider("Trials per scenario", 20, 500, config.TRIALS, step=20)
    seed = st.number_input("Seed", value=config.SEED, step=1)

if "events" not in st.session_state:
    st.session_state.events = []

COLOURS = {"ACCEPT": "#1b9e3a", "REJECT": "#d62728", "ABORT": "#ff8c00"}


@st.cache_data
def cached_run_all(trials, L, depol, seed):
    return pd.DataFrame(run_all(trials, L, depol, seed))


def badge(decision):
    st.markdown(f"<span style='background:{COLOURS[decision]};color:white;padding:4px 14px;"
                f"border-radius:6px;font-weight:600'>{decision}</span>", unsafe_allow_html=True)


tabs = st.tabs(["Overview", "Live Protocol", "Attack Harness",
                "Security Bounds", "Circuit Validation", "Event Log"])

with tabs[0]:
    try:
        st.markdown("""
### The problem
Shor's algorithm breaks RSA and elliptic-curve signatures on a large quantum computer. Digital trust
(bank transfers, contracts, software updates) needs signatures whose security comes from physics,
not from computational hardness.

### The story
**Alice** is a bank's head office, **Bob** a branch, **Charlie** the auditor, **Eve** an attacker.
Alice signs a one-bit payment instruction with quantum keys teleported to Bob and Charlie.
Bob must accept genuine instructions, Charlie must agree with Bob, and nobody (Eve, or a dishonest Bob)
may forge one.

### Protocol flow
1. **BellGuard**: Bell stabilizer test (XX/ZZ) plus decoy teleportations certify each channel, or the session aborts.
2. **Teleport keys**: Alice teleports random Pauli eigenstates for m=0 and m=1 to Bob and Charlie, who measure in random bases.
3. **Sign**: Alice reveals the key (bases and bits) for message m.
4. **Bob checks** the error rate on matched bases against s_a.
5. **Forward**: Bob passes the signature to Charlie.
6. **Charlie checks** against the looser threshold s_v, so anything Bob accepts, Charlie accepts too.
""")
        s_a, s_v = design_thresholds()
        st.markdown(f"Thresholds: **s_a = {s_a:.3f}** (Bob), **s_v = {s_v:.3f}** (Charlie).")
        st.markdown("### Attacks covered")
        st.dataframe(pd.DataFrame([dict(scenario=k, expected=v[1], description=v[2])
                                   for k, v in SCENARIOS.items()]), hide_index=True)
    except Exception as e:
        st.error(f"Overview failed: {e}")

with tabs[1]:
    try:
        name = st.selectbox("Scenario", list(SCENARIOS),
                            format_func=lambda k: f"{k}: {SCENARIOS[k][2]}")
        if st.button("Run", type="primary"):
            st.session_state.live = (name, run_once(name, L, depol, int(seed)))
        if "live" in st.session_state:
            name_run, res = st.session_state.live
            if res.get("logged") is None:
                for v in res["verdicts"]:
                    st.session_state.events.append(dict(time=datetime.now().strftime("%H:%M:%S"),
                                                        scenario=name_run, **v))
                res["logged"] = True
            st.code("\n".join(res["log"]), language="text")
            st.markdown(f"**Expected:** {res['expected']}")
            for i, v in enumerate(res["verdicts"], 1):
                st.markdown(f"#### Verdict {i}: {v['layer']} layer")
                badge(v["decision"])
                st.caption(v["reason"])
                c = st.columns(6)
                c[0].metric("N", v["N"])
                c[1].metric("Mismatches", v["mismatches"])
                c[2].metric("Error rate", f"{v['error_rate']:.1%}")
                c[3].metric("Threshold", "-" if v["threshold"] is None else f"{v['threshold']:.1%}")
                c[4].metric("p-value", f"{v['p_value']:.2e}")
                c[5].metric("Risk", f"{v['risk']:.0f}/100")
                st.info(f"Forensic label: {v['forensic_label'] or '-'}")
    except Exception as e:
        st.error(f"Live protocol failed: {e}")

with tabs[2]:
    try:
        if st.button("Run all attacks", type="primary"):
            st.session_state.harness = cached_run_all(trials, L, depol, int(seed))
        if "harness" in st.session_state:
            df = st.session_state.harness
            attacks = df[df.scenario != "honest"]
            honest = df[df.scenario == "honest"].iloc[0]
            c = st.columns(2)
            c[0].metric("Attack detection rate", f"{attacks.detection_rate.mean():.1%}")
            c[1].metric("False rejections of valid signatures",
                        f"{round(honest.false_rejection_rate * honest.trials)} / {honest.trials}")
            st.dataframe(df, hide_index=True)
            chart = alt.Chart(attacks).mark_bar().encode(
                x=alt.X("detection_rate:Q", title="Detection rate", scale=alt.Scale(domain=[0, 1])),
                y=alt.Y("scenario:N", sort=None, title=None),
                tooltip=["scenario", "detection_rate", "mean_error_rate", "top_label"])
            st.altair_chart(chart, width="stretch")
    except Exception as e:
        st.error(f"Attack harness failed: {e}")
