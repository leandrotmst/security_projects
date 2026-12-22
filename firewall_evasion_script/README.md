# 9. Outbound Firewall Tester (Egress Auditor)

An authorized egress-filtering auditing tool that tests which outbound TCP ports and ICMP traffic are allowed, dropped (timeout), or rejected by the current network's firewall.

## Features
- **Local firewall inspection (`subprocess`):** reads macOS Application Firewall status (`socketfilterfw --getglobalstate`) safely using argument lists (no `shell=True`, preventing Command Injection).
- **ICMP reachability check:** tests outbound ping connectivity to the target host.
- **Multithreaded outbound TCP audit:** tests common egress ports (`21, 22, 23, 25, 53, 80, 110, 143, 443, 445, 587, 3389, 8080, 8443`) against `portquiz.net` using `Queue` + `Lock` + `threading.Thread`, distinguishing `ALLOWED`, `Filtered (TIMEOUT)`, and `REJECTED`.

## Tech Stack
- `socket`, `subprocess`, `threading`, `queue` (standard library)

## How to Run
```bash
python firewall_evasion_script/main.py
```

## Ethical Note
Use only on networks you own or have permission to audit. Keep port lists targeted when testing public endpoints like `portquiz.net`.
