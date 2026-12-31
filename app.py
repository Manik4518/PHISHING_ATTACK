import streamlit as st
import importlib.util
from pathlib import Path
from contextlib import redirect_stdout
from io import StringIO

st.set_page_config(page_title="Phishing Attack Analyzer", page_icon="🔐")

spec = importlib.util.spec_from_file_location(
    "phishing_tool",
    Path(__file__).with_name("Phishing attack.py")
)

phishing_tool = importlib.util.module_from_spec(spec)
spec.loader.exec_module(phishing_tool)

st.title("🔐 PHISHING ATTACK")
st.subheader("URL Security Analyzer")

url = st.text_input("Enter a URL:")

if st.button("Analyse URL"):
    if url.strip():
        url = phishing_tool.normalize_url(url)

        output = StringIO()

        with redirect_stdout(output):
            phishing_tool.print_full_report(url)

        st.text(output.getvalue())
    else:
        st.warning("Please enter a URL.")