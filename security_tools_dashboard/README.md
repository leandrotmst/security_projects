# 11. Flask-Based Security Tools Dashboard

A self-contained local web dashboard (Flask + Bootstrap 5 + SQLite) with user registration/authentication that integrates 6 cybersecurity tools built in this repository.

## Features
- **Authentication & security hardening:**
  - User registration and login stored in local SQLite (`users.db`) using parameterized queries (anti-SQLi).
  - Password hashing via `werkzeug.security` (`generate_password_hash` / `check_password_hash`).
  - Route protection with `@login_required`, `HttpOnly` / `SameSite=Lax` session cookies, and `X-Content-Type-Options` / `X-Frame-Options` headers.
- **Integrated tools (zero duplicated logic — imported directly from sibling modules):**
  1. Password Checker & Generator (`password_manager`)
  2. Multithreaded Port Scanner (`port_scanner`)
  3. Outbound Firewall Tester (`firewall_evasion_script`)
  4. Windows Log Analyzer + Matplotlib Chart (`windows_log_analyzer`)
  5. Packet Parser / IDS Simulator (`packet_parser_simulator`)
  6. JPEG Forensic Detector (`binder_image`, in-memory upload analysis)

## Tech Stack
- `Flask`, `Jinja2`, `Bootstrap 5`, `SQLite3`, `Werkzeug`, `logging`

## How to Run
```bash
pip install flask pandas matplotlib scapy
python security_tools_dashboard/main.py
```
Open `http://127.0.0.1:5001` (uses port `5001` to avoid conflicts with macOS AirPlay Receiver on port `5000`).
