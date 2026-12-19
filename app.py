import math
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime

import altair as alt
import pandas as pd
import streamlit as st

from qsecure import config
from qsecure.attacks import SCENARIOS, run_once
from qsecure.bounds import (complexity, false_reject_bound, forgery_bound, forgery_insight,
                            required_L, required_N, tradeoff_curve, transfer_bound)
from qsecure.circuit import circuit_diagram, validate_all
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


@st.cache_resource
def qiskit_worker():
    # Qiskit's Rust core segfaults when used from a second Streamlit script thread,
    # so every Qiskit call runs on this one long-lived thread.
    return ThreadPoolExecutor(max_workers=1)


@st.cache_data
def cached_validate_all():
    return qiskit_worker().submit(validate_all).result()


@st.cache_data
def cached_circuit_diagram():
    return qiskit_worker().submit(circuit_diagram).result()


@st.cache_data
def cached_tradeoff(N, e_h, e_f):
    return tradeoff_curve(N, e_h, e_f)


def log_chart(df, x, y, colour=None, x_title=None, y_title=None):
    enc = dict(x=alt.X(f"{x}:Q", title=x_title or x),
               y=alt.Y(f"{y}:Q", title=y_title or y, scale=alt.Scale(type="log")))
    if colour:
        enc["color"] = alt.Color(f"{colour}:N", title=None)
    return alt.Chart(df).mark_line().encode(**enc, tooltip=list(df.columns))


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

with tabs[3]:
    try:
        s_a, s_v = design_thresholds(e_max)
        c = st.columns(2)
        eps = c[0].select_slider("Target failure probability eps",
                                 options=[10.0 ** -k for k in range(3, 16)], value=1e-9,
                                 format_func=lambda v: f"1e-{round(-math.log10(v))}")
        N_sel = c[1].slider("Matched positions N", 100, 10000, config.L // 2, step=100)
        req_L, overhead = required_L(eps, e_max)
        m = st.columns(4)
        m[0].metric("s_a (Bob)", f"{s_a:.3f}")
        m[1].metric("s_v (Charlie)", f"{s_v:.3f}")
        m[2].metric("Required N", required_N(eps, (config.E_FORGE - e_max) / 3))
        m[3].metric(f"Required L for eps={eps:.0e}", req_L, help=f"plus {overhead} test qubits per recipient")

        Ns = pd.Series(range(100, 10001, 100), name="N")
        bounds = pd.concat([
            pd.DataFrame(dict(N=Ns, bound=false_reject_bound(Ns, s_a, e_max), kind="False rejection")),
            pd.DataFrame(dict(N=Ns, bound=forgery_bound(Ns, s_v, config.E_FORGE), kind="Forgery acceptance")),
            pd.DataFrame(dict(N=Ns, bound=transfer_bound(Ns, s_a, s_v), kind="Transfer failure"))])
        bounds = bounds[bounds.bound > 0]
        rule = alt.Chart(pd.DataFrame(dict(eps=[eps]))).mark_rule(strokeDash=[4, 4]).encode(y="eps:Q")
        st.markdown("#### Hoeffding bounds vs N")
        lines = log_chart(bounds, "N", "bound", "kind", y_title="Probability (log)").encode(
            strokeDash=alt.StrokeDash("kind:N", title=None))
        st.altair_chart(lines + rule, width="stretch")
        st.caption("s_a and s_v split the gap between e_max and the 25% forgery floor into thirds, so all three "
                   "margins are equal and the three curves coincide. The dashed line is the target eps.")

        st.markdown(f"#### Exact binomial trade-off at N = {N_sel} (sweeping the threshold s)")
        curve = cached_tradeoff(N_sel, 2 * depol / 3, config.E_FORGE)
        curve = curve.assign(honest_reject=1 - curve.honest_accept)
        curve = curve[(curve.forge_accept > 0) & (curve.honest_reject > 0)]
        trade = alt.Chart(curve).mark_line(point=True).encode(
            x=alt.X("honest_reject:Q", title="Honest rejection = 1 - honest acceptance (log)",
                    scale=alt.Scale(type="log")),
            y=alt.Y("forge_accept:Q", title="Forgery acceptance (log)", scale=alt.Scale(type="log")),
            tooltip=["s", "honest_accept", "forge_accept"])
        st.altair_chart(trade, width="stretch")
        st.caption("Each point is one threshold s. Bottom-left is better: valid signatures pass and "
                   "25% insider forgeries fail. Honest noise is 2p/3 from the sidebar.")
        st.markdown("#### Complexity")
        st.json(complexity(L, config.T_BELL, config.D_DECOY))
        st.info(forgery_insight())
    except Exception as e:
        st.error(f"Security bounds failed: {e}")

with tabs[4]:
    try:
        res = cached_validate_all()
        n_pass = sum(r["passed"] for r in res["rows"])
        colour = "#1b9e3a" if res["all_passed"] else "#d62728"
        st.markdown(f"<span style='background:{colour};color:white;padding:6px 16px;border-radius:6px;"
                    f"font-weight:700'>{n_pass}/{len(res['rows'])} PASSED</span>", unsafe_allow_html=True)
        st.markdown("Teleportation circuit with deferred measurement (state |+>, no Pauli error, X-basis readout):")
        st.code(cached_circuit_diagram(), language="text")
        st.dataframe(pd.DataFrame(res["rows"]), hide_index=True)
    except Exception as e:
        st.error(f"Circuit validation failed: {e}")

with tabs[5]:
    try:
        events = pd.DataFrame(st.session_state.events)
        if events.empty:
            st.caption("No verdicts yet. Run a scenario in the Live Protocol tab.")
        else:
            st.dataframe(events, hide_index=True)
            st.download_button("Download CSV", events.to_csv(index=False), "qsecure_events.csv", "text/csv")
        st.button("Clear log", on_click=lambda: st.session_state.update(events=[]))
    except Exception as e:
        st.error(f"Event log failed: {e}")
