# 6. Phishing Page PoC (Offline Awareness)

An offline, local-only Flask simulation designed for security awareness training — demonstrating social-engineering urgency tactics, structured local event logging, and red-flag education.

## Features
- **Simulated password-reset page (`/login`):** uses a generic fictional alert without cloning any real third-party brand.
- **Safe local logging (`events.log`):** records timestamp, local IP, User-Agent, username, and email as JSON Lines while **masking passwords** (`*` + length only, never plaintext).
- **Awareness screen (`/awareness`):** explains the simulation and highlights red flags (false urgency, HTTP/local URL, unexpected reset prompts).
- **Logs dashboard (`/logs`):** displays all recorded simulation attempts in a responsive table.

## Tech Stack
- `Flask`, `Jinja2`, `logging`, `json`, `pathlib`

## How to Run
```bash
pip install flask
python phishing_page/main.py
```
Open `http://127.0.0.1:5000` locally and test with dummy data.
