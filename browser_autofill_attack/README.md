# 5. Browser Autofill Attack Simulation

A local Flask security-awareness web app demonstrating how visually hidden form fields can capture extra personal information when users accept browser autofill.

## Features
- **Interactive demo form (`/login`):** displays visible fields (`Full Name`, `E-mail`) alongside off-screen CSS fields (`street-address`, `tel`, `postal-code`, `organization`) with a **"Reveal hidden fields"** toggle button.
- **Educational result page (`/result`):** compares visible vs. hidden fields received by the server, flagging exposed fields and listing defensive mitigations.
- **AppSec hardening:** uses Jinja2 auto-escaping (XSS protection), `os.urandom(24)` session secret, and defensive headers (`X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`).

## Tech Stack
- `Flask`, `Jinja2`, HTML/CSS/JS

## How to Run
```bash
pip install flask
python browser_autofill_attack/main.py
```
Open `http://127.0.0.1:5000` locally and test using dummy autofill profile data.
