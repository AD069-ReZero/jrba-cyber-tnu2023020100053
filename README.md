# Sembaruthi Pharmacy – SOC analysis

AI-assisted working project for the JRBA practical assessment. It reads the synthetic starter files locally. No network scanning, live email links, or real targets are used. Student review and final reports remain pending.

## Setup (Windows)

Open the project root in VS Code. In a terminal:

```powershell
python -m venv .venv
.venv\Scripts\activate
python -m pip install -r requirements.txt
```

Use Python 3.10–3.13. If PowerShell blocks activation, use `.venv\Scripts\python.exe` instead of `python` in the commands.

| Command | Purpose |
|---|---|
| `python triage.py` | Parse logs and generate timeline.csv |
| `python detections.py` | Generate alerts.csv and evaluate thresholds |
| `python phishing.py` | Score emails and export iocs.csv |
| `python vulnreview.py` | Generate risk_register.csv |
| `python -m pytest -v` | Run automated tests |

Generated CSV files appear under `out/`, which is ignored by Git. Keep `data/` and `config/` unchanged. The YAML files describe the Python detection rules in Sigma style; they have not been validated in a live SIEM.

## Submission work remaining

Review the code, rerun the five commands, compare with the PDF, and finish the incident report, bug notes, Report and AI Log in your own words. Preserve the actual AI attribution in the code and log. Publish the public repository using the exact required name, verify a green GitHub Actions run, and record your own three-minute demo. Do not submit the draft as independently written work.
