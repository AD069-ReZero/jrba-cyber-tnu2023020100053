# Sembaruthi Pharmacy – Cybersecurity Analyst Assessment (`jrba-cyber-tnu2023020100053`)

**Author:** Aritra Adak (`TNU2023020100053`, The Neotia University — `TNU102026`)

Defensive SOC analysis, threat detection, phishing triage, CVSS v3.1 vulnerability review, and automated pytest regression testing for the synthetic **Sembaruthi Pharmacy (`pharm-web01`)** security incident. All analysis runs offline on synthetic starter logs, `.eml` files, and server configs (`data/` and `config/` remain unchanged; no live targets or external email links are contacted).

## Project Links & Deliverables

| Deliverable | Link |
|---|---|
| Public GitHub Repository | https://github.com/AD069-ReZero/jrba-cyber-tnu2023020100053 |
| GitHub Actions CI | https://github.com/AD069-ReZero/jrba-cyber-tnu2023020100053/actions |
| Incident Report | [INCIDENT_REPORT.md](INCIDENT_REPORT.md) |
| Bug Fix Notes | [BUGS.md](BUGS.md) |
| Google Drive Folder (`JRBA_CYBER_TNU102026_TNU2023020100053_AritraAdak`) | https://drive.google.com/drive/folders/1uNnRu7bSAvCjXDDwS3GDQVIGGu3K23GC |
| Main Report (`CYBER_TNU2023020100053_Report`) | https://docs.google.com/document/d/1b9Tz3b3oBPzf9BEfCQ9ccTo-xoAndIKHr8qQTY7b20o/edit |
| AI Usage Log (`CYBER_TNU2023020100053_AI_Log`) | https://docs.google.com/spreadsheets/d/1JaDx3_ow1c6u4eHeJlNX_aq3hQ4f93LtxdySvF0qM0s/edit |
| Demo Video (`CYBER_TNU2023020100053_Demo.mp4`) | https://drive.google.com/file/d/17qkXMmE6FAnH4dKyNK96gCvtwwbCcE6-/view?usp=drivesdk |

## Setup (Windows / Python 3.12–3.13)

Run all commands from the repository root with Python standard library + `pytest` only:

```powershell
python -m venv .venv
.venv\Scripts\activate
python -m pip install -r requirements.txt
```

If PowerShell blocks script activation, invoke `.venv\Scripts\python.exe` directly.

## The 5 Assessment Commands

| Command | Purpose | Verified Summary Output |
|---|---|---|
| `python triage.py` | Parse `data/auth.log` and `data/access.log` and write `out/timeline.csv` | `231` auth events (`162` failed, `64` accepted, `93` invalid-user), `6294` web requests (`313` IPs), `2` compromised logins (`backup`, `support`), `11` timeline rows |
| `python detections.py` | Run 6 MITRE ATT&CK rules, tune thresholds, and write `out/alerts.csv` | `19` alerts across 6 rules; threshold `10` (5m) gives `1.00` precision & `1.00` recall; `12` credential-stuffing IPs (`2` succeeded) |
| `python phishing.py` | Analyse `data/emails/mail1.eml`–`mail4.eml` and export defanged `out/iocs.csv` | Scores: `20` (`phishing`), `0` (`clean`), `4` (`suspicious`), `6` (`phishing`); `9` defanged IOCs saved |
| `python vulnreview.py` | Audit `config/sshd_config`, `config/nginx.conf`, and web app findings with CVSS v3.1 to `out/risk_register.csv` | `12` findings (`2` Critical, `2` High, `6` Medium, `2` Low) led by `APP-2` (`9.8`), `SSH-2` (`9.1`), `SSH-1` (`8.1`) |
| `python -m pytest -v` | Run automated unit and regression tests | `26 passed` covering `sec_utils.py` and all 4 analysis modules |

## Repository Structure

- `triage.py`, `detections.py`, `phishing.py`, `vulnreview.py`, `sec_utils.py` — SOC analysis and debugged security helper modules.
- `rules/` — 6 Sigma-style YAML rules (`T1110.001`, `T1110.003`, `T1078`, `T1136.001`, `T1110.004`, `T1190`).
- `tests/test_sec.py` & `.github/workflows/tests.yml` — 26 automated tests and GitHub Actions workflow (Python `3.12`).
- `data/` & `config/` — Unmodified synthetic starter logs, `.eml` files, `ground_truth.csv`, `sshd_config`, and `nginx.conf`.
- `INCIDENT_REPORT.md` & `BUGS.md` — Incident report (200–500 words, 6 headings) and verified reproduction notes for all 6 `sec_utils.py` fixes.
- `.gitignore` — Excludes `.venv/`, `__pycache__/`, `out/`, and `.pytest_cache/`.

## Attribution

Initial AI-assisted draft commits (`fce6150` through `d12c494`) are preserved in Git history with their original authorship (`ChatGPT AI-assisted draft`). All code, CVSS v3.1 calculations, MITRE ATT&CK mappings, bug reproductions, and documentation were subsequently verified and updated on Python 3.13.5, and all AI interactions are documented in `CYBER_TNU2023020100053_AI_Log`.
