# 3. Multithreaded Port Scanner

A fast TCP port scanner supporting single IPs and CIDR subnets (`ipaddress`), built with a pure Python **Worker Pool** (`threading.Thread`, `queue.Queue`, `threading.Lock`) and automated CSV/HTML reporting.

## Features
- **IP & CIDR subnet support:** scans a single host (e.g., `127.0.0.1`) or an entire subnet (`192.168.1.0/24`).
- **Concurrency with pure `threading`:** uses a thread-safe `Queue` of `(ip, port)` tasks and a `Lock` protecting shared results, sorted by IP and port on completion.
- **Service identification:** maps open ports via a `COMMON_PORTS` dictionary with fallback to `socket.getservbyport()`.
- **Reporting:** exports results to `port_scanner/report.csv` and `port_scanner/report.html` (using `html.escape()` to prevent HTML injection).

## Tech Stack
- `socket`, `threading`, `queue`, `ipaddress`, `csv`, `html`, `pathlib` (standard library)

## How to Run
```bash
python port_scanner/main.py
```

## Ethical Note
Only scan `127.0.0.1` or networks and hosts you own or have explicit authorization to test.
