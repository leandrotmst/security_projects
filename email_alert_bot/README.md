# 14. Email Notification Bot (for Security Alerts)

A lightweight SOC alerting bot that plugs directly into `windows_log_analyzer.run_analysis()` and sends a consolidated security alert summary over SSL/TLS SMTP whenever `CRITICAL` or `WARNING` events are detected.

## Features
- **Modular SOC architecture:** reuses `windows_log_analyzer/main.py` directly instead of duplicating log parsing or detection rules.
- **Severity triage:** separates `CRITICAL` and `WARNING` findings into a single consolidated email to prevent alert fatigue/spam.
- **Encrypted transport & secret hygiene:** connects via `smtplib.SMTP_SSL` with `ssl.create_default_context()` and loads `SENDER_EMAIL`, `APP_PASSWORD`, and `RECEIVER_EMAIL` from `.env`.

## Tech Stack
- `smtplib`, `email.message`, `ssl`, `os`, `pathlib` (standard library)
- `python-dotenv` + `windows_log_analyzer`

## Setup & Run
1. Set `SENDER_EMAIL`, `APP_PASSWORD`, and `RECEIVER_EMAIL` in the root `.env` file (see `.env-example`).
2. Run:
```bash
python email_alert_bot/main.py
```
