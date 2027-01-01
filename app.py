import streamlit as st
import importlib.util
import socket
import ipaddress

from pathlib import Path
from contextlib import redirect_stdout
from io import StringIO
from urllib.parse import urlparse


# Check whether the URL points to a public IP address
def is_public_url(url):
    try:
        hostname = urlparse(url).hostname

        if not hostname:
            return False

        addresses = socket.getaddrinfo(hostname, None)

        if not addresses:
            return False

        for address in addresses:
            ip = ipaddress.ip_address(address[4][0])

            if not ip.is_global:
                return False

        return True

    except (ValueError, socket.gaierror):
        return False


# Page settings
st.set_page_config(
    page_title="Phishing Attack Analyzer",
    page_icon="🔐"
)


# Load the phishing detection project
spec = importlib.util.spec_from_file_location(
    "phishing_tool",
    Path(__file__).with_name("Phishing attack.py")
)

phishing_tool = importlib.util.module_from_spec(spec)
spec.loader.exec_module(phishing_tool)


# Website interface
st.title("🔐 PHISHING ATTACK")
st.subheader("URL Security Analyzer")

url = st.text_input("Enter a URL:")


# Analyse button
if st.button("Analyse URL"):

    if url.strip():

        url = phishing_tool.normalize_url(url)

        # Security check
        if not is_public_url(url):
            st.error(
                "Invalid or private URL. "
                "Please enter a public website."
            )
            st.stop()

        # Generate phishing report
        output = StringIO()

        with redirect_stdout(output):
            phishing_tool.print_full_report(url)

        st.text(output.getvalue())

    else:
        st.warning("Please enter a URL.")