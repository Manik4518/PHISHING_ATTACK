# PHISHING ATTACK – URL Security Analyzer

🌐 **Live Website:** https://phishingattack-epyverqrr7pgmzgejrzwde.streamlit.app/


# PHISHING ATTACK - URL SECURITY ANALYZER

Ethical phishing-awareness and defensive URL-analysis project for authorized labs and training.

## Files
- `phishing_attack.py` — main Python program with 12 modules
- `README.md` — documentation
- `setup.sh` — Kali/Linux setup and launcher

## 12 Modules
01. URL Analyzer
02. Domain Analyzer
03. IP Resolver
04. DNS Analyzer
05. SSL/TLS Checker
06. Redirect Analyzer
07. Security Headers
08. Suspicious Keywords
09. URL Shortener Detector
10. Punycode Detector
11. Risk Score
12. Full Phishing Report

## Risk Levels
- LOW: 0–29
- MEDIUM: 30–59
- HIGH: 60–100

The score is a heuristic for awareness; it does not prove that a URL is malicious or safe.

## Kali Linux
```bash
chmod +x setup.sh
./setup.sh
```
Or:
```bash
python3 phishing_attack.py
```

No third-party Python packages are required.

## Safety
Use only on URLs and systems you are authorized to analyze. This project does not create phishing pages or collect credentials.
