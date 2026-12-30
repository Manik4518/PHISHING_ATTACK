#!/usr/bin/env python3
"""PHISHING ATTACK - Ethical Phishing Awareness & URL Analyzer"""
import http.client
import ipaddress
import re
import socket
import ssl
from urllib.parse import urljoin, urlparse

RISKY_WORDS = {"login", "verify", "verification", "secure", "security", "account", "update",
               "password", "signin", "bank", "confirm", "wallet", "free", "urgent"}
SHORT_LINK_HOSTS = {"bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly", "cutt.ly",
                    "rebrand.ly", "shorturl.at", "rb.gy", "t.ly", "tiny.cc"}
HEADER_NAMES = {
    "strict-transport-security": "HSTS",
    "content-security-policy": "CSP",
    "x-frame-options": "X-Frame-Options",
    "x-content-type-options": "X-Content-Type-Options",
    "referrer-policy": "Referrer-Policy",
    "permissions-policy": "Permissions-Policy",
}
MENU_ITEMS = ["URL Analyzer", "Domain Analyzer", "IP Resolver", "DNS Analyzer", "SSL/TLS Checker",
              "Redirect Analyzer", "Security Headers", "Suspicious Keywords", "URL Shortener Detector",
              "Punycode Detector", "Risk Score", "Full Phishing Report"]
LINE = "=" * 60
DASH = "-" * 60


def show(items, prefix):
    for item in items:
        print(prefix + item)


def normalize_url(raw):
    raw = raw.strip()
    if raw.lower().startswith(("http://", "https://")):
        return raw
    return "https://" + raw


def inspect_url(url):
    score = 0
    notes = []
    if urlparse(url).scheme != "https":
        score += 15
        notes.append("HTTPS is not enabled.")
    if "@" in urlparse(url).netloc:
        score += 20
        notes.append("URL contains '@', which can hide the real destination.")
    if len(url) > 100:
        score += 10
        notes.append("URL is unusually long.")
    return score, notes


def inspect_domain(url):
    host = (urlparse(url).hostname or "").lower()
    notes = []
    if not host:
        notes.append("No valid hostname detected.")
    if not is_ip(host) and host.count(".") >= 3:
        notes.append("Hostname contains multiple subdomains.")
    return host, notes


def resolve_ip(host):
    # IPv4 aur IPv6 dono
    if not host:
        return "Unable to resolve"
    try:
        records = socket.getaddrinfo(host, None)
    except (socket.gaierror, UnicodeError):
        return "Unable to resolve"
    addresses = []
    for record in records:
        address = record[4][0]
        if address not in addresses:
            addresses.append(address)
    return ", ".join(addresses)


def is_ip(host):
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


def dns_details(host):
    if not host:
        return ["No hostname available."]
    try:
        addresses = sorted({record[4][0] for record in socket.getaddrinfo(host, None)})
        return ["A/AAAA resolution: " + ", ".join(addresses[:10]),
                "Canonical name: " + socket.getfqdn(host)]
    except (socket.gaierror, UnicodeError):
        return ["DNS resolution failed."]


def tls_summary(host):
    if not host:
        return "No hostname available."
    try:
        context = ssl.create_default_context()
        with socket.create_connection((host, 443), timeout=5) as raw_sock:
            with context.wrap_socket(raw_sock, server_hostname=host) as tls_sock:
                cipher = tls_sock.cipher()
                return f"TLS: {tls_sock.version()}; Cipher: {cipher[0] if cipher else 'Unknown'}"
    except Exception as error:
        return f"TLS check failed: {type(error).__name__}"


def fetch(url, method="GET"):
    parts = urlparse(url)
    failure = None, None, {}
    if parts.scheme not in ("http", "https") or not parts.hostname:
        return failure
    connection = None
    try:
        secure = parts.scheme == "https"
        port = parts.port or (443 if secure else 80)
        if secure:
            connection = http.client.HTTPSConnection(
                parts.hostname, port, timeout=7, context=ssl.create_default_context())
        else:
            connection = http.client.HTTPConnection(parts.hostname, port, timeout=7)
        target = parts.path or "/"
        if parts.query:
            target += "?" + parts.query
        connection.request(method, target, headers={"User-Agent": "Phishing-Attack-Analyzer/1.0"})
        response = connection.getresponse()
        headers = {}
        for key, value in response.getheaders():
            headers[key.lower()] = value
        return response, response.status, headers
    except Exception:
        return failure
    finally:
        if connection:
            connection.close()


def trace_redirects(url):
    hops = []
    for _ in range(5):
        _, status, headers = fetch(url, "HEAD")
        if status is None:
            return hops, "Unable to connect."
        location = headers.get("location")
        if status not in {301, 302, 303, 307, 308} or not location:
            break
        next_url = urljoin(url, location)
        hops.append(f"{status}: {url} -> {next_url}")
        url = next_url
    return hops, "Redirect analysis completed."


def final_url(url):
    # redirects follow karke last URL nikalta hai (max 5)
    for _ in range(5):
        _, status, headers = fetch(url, "HEAD")
        location = headers.get("location")
        if status not in {301, 302, 303, 307, 308} or not location:
            break
        url = urljoin(url, location)
    return url


def check_headers(url):
    url = final_url(url)
    _, status, headers = fetch(url)
    if status is None:
        return None, "Unable to retrieve HTTP headers."
    found = []
    for key, label in HEADER_NAMES.items():
        found.append((label, headers.get(key)))
    return found, f"Checked URL: {url} (HTTP status: {status})"


def print_headers(found, prefix=""):
    if not found:
        return
    for label, value in found:
        if value:
            print(prefix + "[+] " + label + ": Present")
        else:
            print(prefix + "[!] " + label + ": Missing")


def find_keywords(url):
    words = set(re.findall(r"[a-zA-Z0-9]+", url.lower()))
    hits = sorted(words & RISKY_WORDS)
    return hits, min(25, len(hits) * 5)


def is_shortener(host):
    return host.removeprefix("www.") in SHORT_LINK_HOSTS


def is_punycode(host):
    # xn-- wale aur Unicode (look-alike letters) wale domain
    return host.startswith("xn--") or ".xn--" in host or not host.isascii()


def assess_risk(url):
    score, notes = inspect_url(url)
    host, _ = inspect_domain(url)
    if is_ip(host):
        score += 20
        notes.append("URL uses an IP address instead of a normal domain.")
    elif host.count(".") >= 3:
        score += 10
        notes.append("Hostname contains multiple subdomains.")
    if is_shortener(host):
        score += 15
        notes.append("URL uses a known URL-shortening service.")
    hits, keyword_score = find_keywords(url)
    if hits:
        score += keyword_score
        notes.append("Suspicious keywords: " + ", ".join(hits))
    if is_punycode(host):
        score += 15
        notes.append("Possible internationalized/punycode domain.")
    score = min(score, 100)
    if score >= 60:
        level = "HIGH"
    elif score >= 30:
        level = "MEDIUM"
    else:
        level = "LOW"
    return host, score, level, notes


def print_full_report(url):
    host, score, level, notes = assess_risk(url)
    if level == "HIGH":
        advice = "Do not enter credentials or sensitive information."
    elif level == "MEDIUM":
        advice = "Verify the domain and source before continuing."
    else:
        advice = "No obvious indicators found, but always verify the source."
    print("\n" + LINE + "\n                 FULL PHISHING REPORT\n" + LINE)
    print(f"URL: {url}\nDomain: {host or 'Unknown'}\nIP Address: {resolve_ip(host)}\n"
          f"Risk Score: {score}/100\nRisk Level: {level}")

    print("\n[DNS ANALYZER]")
    show(dns_details(host), "  ")

    print("\n[SSL/TLS CHECKER]\n  " + tls_summary(host))

    hops, message = trace_redirects(url)
    print("\n[REDIRECT ANALYZER]")
    show(hops or ["No redirects detected or target could not be reached."], "  ")
    print("  " + message)

    found, message = check_headers(url)
    print("\n[SECURITY HEADERS]\n  " + message)
    print_headers(found, "  ")

    hits, _ = find_keywords(url)
    print("\n[SUSPICIOUS KEYWORDS]\n  " + (", ".join(hits) or "None detected."))

    print("\n[RISK FINDINGS]")
    if notes:
        show(notes, "  [!] ")
    else:
        print("  [+] No obvious phishing indicators detected.")

    print("\n[RECOMMENDATION]\n  " + advice)
    print(LINE)


def print_menu():
    print("\n" + LINE + "\n              PHISHING ATTACK\n         URL SECURITY ANALYZER\n" + LINE)
    for number, title in enumerate(MENU_ITEMS, 1):
        print(f"[{number:02}] {title}")
    print("[00] Exit\n" + LINE)


def run_option(choice, url, host):
    if choice == "01":
        points, notes = inspect_url(url)
        print("01. URL ANALYZER\nURL:", url, f"\nBasic indicator score: {points}/100")
        show(notes, "[!] ")
    elif choice == "02":
        host, notes = inspect_domain(url)
        print("02. DOMAIN ANALYZER\nDomain:", host or "Unknown")
        show(notes, "[+] ")
    elif choice == "03":
        print("03. IP RESOLVER\nDomain:", host or "Unknown", "\nIP Address:", resolve_ip(host))
    elif choice == "04":
        print("04. DNS ANALYZER")
        show(dns_details(host), "[+] ")
    elif choice == "05":
        print("05. SSL/TLS CHECKER\n" + tls_summary(host))
    elif choice == "06":
        print("06. REDIRECT ANALYZER")
        hops, message = trace_redirects(url)
        if hops:
            show(hops, "[!] ")
        else:
            print("[+] No redirects detected.")
        print(message)
    elif choice == "07":
        print("07. SECURITY HEADERS")
        found, message = check_headers(url)
        print(message)
        print_headers(found)
    elif choice == "08":
        hits, _ = find_keywords(url)
        print("08. SUSPICIOUS KEYWORDS\nMatched:", ", ".join(hits) or "None")
    elif choice == "09":
        print("09. URL SHORTENER DETECTOR\nDetected:", "YES" if is_shortener(host) else "NO")
    elif choice == "10":
        print("10. PUNYCODE DETECTOR\nDetected:", "YES" if is_punycode(host) else "NO")
    elif choice == "11":
        _, score, level, notes = assess_risk(url)
        print("11. RISK SCORE\nRisk Score:", f"{score}/100", "\nRisk Level:", level)
        show(notes, "[!] ")
    elif choice == "12":
        print_full_report(url)


def main():
    print(LINE + "\n        PHISHING ATTACK - URL SECURITY ANALYZER\n"
          "        Ethical Cybersecurity Awareness Project\n" + LINE)
    valid = {f"{number:02}" for number in range(1, len(MENU_ITEMS) + 1)}
    while True:
        print_menu()
        choice = input("Enter your choice: ").strip()
        if choice == "00":
            print("\nExiting...")
            break
        if choice not in valid:
            print("[!] Invalid choice.")
            continue
        url = input("\nEnter a URL: ").strip()
        if not url:
            print("[!] Please enter a URL.")
            continue
        try:
            url = normalize_url(url)
            host = assess_risk(url)[0]
            print("\n" + DASH)
            run_option(choice, url, host)
            print(DASH)
        except ValueError:
            print("[!] Invalid URL.")


if __name__ == "__main__":
    main()