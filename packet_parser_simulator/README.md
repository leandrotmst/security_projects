# 10. Packet Parser & Lightweight IDS Simulator

An offline network packet simulator and lightweight Intrusion Detection System (IDS) built with `scapy` and `logging` — no root privileges or live packet sniffing required.

## Features
- **Synthetic traffic generation:** builds normal and suspicious DNS (`UDP/53`) and HTTP (`TCP/80`) packets, saves them to `sample_traffic.pcap` (`wrpcap`), and reads them back (`rdpcap`).
- **DNS IDS rules:** detects potential **DNS Tunneling** (abnormally long domain names > 50 chars) and known malicious C2 domains.
- **HTTP IDS rules:** parses request lines and headers (`Host`, `User-Agent`) to flag scanner User-Agents (`sqlmap`, `nikto`, `nmap`, `masscan`), **Path Traversal** (`../`), **SQL Injection** (`' or 1=1`, `union select`), and **Sensitive File Access** (`/.env`, `/etc/passwd`).
- **Structured logging & reuse:** logs alerts to console and `ids_alerts.log`, and exposes `run_simulation()` returning structured events for the Flask Dashboard.

## Tech Stack
- `scapy`, `logging`, `pathlib`

## How to Run
```bash
pip install scapy
python packet_parser_simulator/main.py
```
