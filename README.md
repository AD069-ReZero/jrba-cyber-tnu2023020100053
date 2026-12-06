# Sembaruthi Pharmacy – SOC Analysis (`jrba-cyber-tnu2023020100053`)

Cybersecurity Analyst practical assessment project for the fictional Sembaruthi Pharmacy incident (`pharm-web01`). All scripts read the synthetic starter logs, emails, and server configurations locally; no network scanning, live email links, or external targets are used.

## Setup (Windows)

Open the project root (`jrba-cyber-tnu2023020100053`) in VS Code and create a Python 3.12 or 3.13 virtual environment:

```powershell
python -m venv .venv
.venv\Scripts\activate
python -m pip install -r requirements.txt
```

If PowerShell blocks script activation, run `.venv\Scripts\python.exe` directly.

| Command | Purpose |
|---|---|
| `python triage.py` | Parse `auth.log` and `access.log`, print triage summary, and generate `out/timeline.csv` |
| `python detections.py` | Run 6 MITRE ATT&CK rules, evaluate brute-force thresholds, and save `out/alerts.csv` |
| `python phishing.py` | Score `mail1.eml`–`mail4.eml` and export defanged IOCs to `out/iocs.csv` |
| `python vulnreview.py` | Audit `sshd_config`, `nginx.conf`, and web app findings with CVSS v3.1 to `out/risk_register.csv` |
| `python -m pytest -v` | Run all 26 automated unit and regression tests |

## Project Notes

- Generated CSV outputs are written to `out/`, which is excluded by `.gitignore` alongside `.venv/`, `__pycache__/`, and `.pytest_cache/`.
- `data/` and `config/` remain unchanged from the official starter pack.
- The 6 YAML files in `rules/` express the Python detection rules in Sigma style with MITRE ATT&CK tags (descriptive rules; not validated in a live SIEM).
- Verified locally on Python 3.13.5 (`26 passed`). Initial AI-assisted draft commits in `.git` are preserved with their original authorship; subsequent review and documentation updates are recorded separately.
