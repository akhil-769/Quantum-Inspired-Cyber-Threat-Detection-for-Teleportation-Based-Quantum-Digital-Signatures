import streamlit as st
st.set_page_config(page_title="Q-Secure", layout="wide")
st.title("Q-Secure")
tabs = st.tabs(["Overview", "Live Protocol", "Attack Harness",
                "Security Bounds", "Circuit Validation", "Event Log"])
