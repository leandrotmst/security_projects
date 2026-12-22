# 4. Educational Keylogger PoC

A controlled proof-of-concept demonstrating low-level keyboard event listening, active window enumeration, MAC collection, and automated SMTP reporting.

## Features
- Captures keystrokes in a local test session using `pynput.keyboard.Listener` (stops cleanly on `Esc`).
- Collects local MAC address (`getmac`) and open window titles (`pywinctl`).
- Sends the session summary via SSL SMTP (`smtplib.SMTP_SSL`) using credentials stored in `.env`.

## Tech Stack
- `pynput`, `pywinctl`, `getmac`, `python-dotenv`
- `smtplib`, `email.message`, `os` (standard library)

## Setup & Run
1. Configure `SENDER_EMAIL`, `APP_PASSWORD`, and `RECEIVER_EMAIL` in `.env` (never commit `.env`).
2. Run in your own test environment:
```bash
pip install pynput pywinctl getmac python-dotenv
python keylogger/main.py
```

## Ethical Note
**Strictly for educational use on systems you own.** Always disclose monitoring software and never deploy without explicit written consent.
