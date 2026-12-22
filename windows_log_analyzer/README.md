# 8. Windows Log Analyzer (Mini-SIEM)

A multi-format Windows Security Event Log parser and anomaly detector built with `pandas`, `re`, `glob`, and `matplotlib` — also integrated directly into the Flask Dashboard and Email Alert Bot.

## Features
- **Multi-format ingestion:** discovers and normalizes `.log`, `.txt`, and `.csv` files from `sample_logs/` into a single unified, chronologically sorted `pandas.DataFrame`.
- **SIEM detection rules (`run_analysis()`):**
  - **Brute Force (`4625`):** sliding time-window check (`>= 5` failures per IP within 2 minutes).
  - **Password Spraying (`4625`):** flags IPs targeting `>= 4` distinct usernames.
  - **Suspicious Success (`4624`):** logins after multiple failures or late-night logins (`< 06:00`).
  - **Critical Events:** immediate alerts for Account Lockout (`4740`) and Audit Log Cleared (`1102`).
- **Visualization:** horizontal bar chart of failed logins by source IP, supporting both interactive CLI (`plt.show()`) and headless PNG export (`FigureCanvasAgg`) for Flask.

## Tech Stack
- `pandas`, `matplotlib`, `re`, `glob`, `pathlib`

## How to Run
```bash
pip install pandas matplotlib
python windows_log_analyzer/main.py
```
