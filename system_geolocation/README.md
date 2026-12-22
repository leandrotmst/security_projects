# 2. System Info & Geolocation Extractor

A system fingerprinting and network footprinting script that collects local host metadata and queries the IPinfo API for public IP, ISP, and approximate geolocation.

## Features
- **Local system fingerprinting:** OS name, release version, CPU architecture, hostname, and MAC address.
- **Network footprinting:** fetches public IP, ISP/organization, city/region, and coordinates via `https://ipinfo.io/json`.
- **Safe secret handling:** loads `IPINFO_TOKEN` from `.env` via `python-dotenv` (never hardcoded).

## Tech Stack
- `platform`, `os` (standard library)
- `getmac`, `requests`, `python-dotenv`

## Setup & Run
1. Add `IPINFO_TOKEN=<your_token>` to the root `.env` file (see `.env-example`).
2. Run:
```bash
pip install getmac requests python-dotenv
python system_geolocation/main.py
```

## Ethical & Privacy Note
Never commit real public IP addresses, MAC addresses, or API tokens to version control.
