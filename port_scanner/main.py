import socket
import threading
import queue
import ipaddress
import csv
import html
import time
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent

COMMON_PORTS = {
    20: "FTP-DATA",
    21: "FTP",
    22: "SSH",
    23: "Telnet",
    25: "SMTP",
    53: "DNS",
    67: "DHCP-Server",
    68: "DHCP-Client",
    69: "TFTP",
    80: "HTTP",
    88: "Kerberos",
    110: "POP3",
    111: "RPCbind",
    123: "NTP",
    135: "MS-RPC",
    137: "NetBIOS-NS",
    138: "NetBIOS-DGM",
    139: "NetBIOS-SSN",
    143: "IMAP",
    161: "SNMP",
    162: "SNMP-Trap",
    389: "LDAP",
    443: "HTTPS",
    445: "SMB",
    465: "SMTPS",
    514: "Syslog",
    587: "SMTP-Submission",
    636: "LDAPS",
    873: "rsync",
    993: "IMAPS",
    995: "POP3S",
    1433: "MSSQL",
    1521: "Oracle-DB",
    2049: "NFS",
    2375: "Docker-HTTP",
    2376: "Docker-HTTPS",
    3306: "MySQL",
    3389: "RDP",
    5432: "PostgreSQL",
    5900: "VNC",
    6379: "Redis",
    8000: "HTTP-Alt",
    8080: "HTTP-Proxy",
    8443: "HTTPS-Alt",
    9000: "SonarQube / PHP-FPM",
    9200: "Elasticsearch",
    27017: "MongoDB",
}

def get_port_name(port: int, protocol: str = "tcp") -> str:
    if port in COMMON_PORTS:
        return COMMON_PORTS[port]
    try:
        return socket.getservbyport(port, protocol).upper()
    except OSError:
        return "Unknown"

def scan_port(ip: str, port: int, timeout: float = 0.5) -> dict | None:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.settimeout(timeout)
        is_open = s.connect_ex((ip, port)) == 0

    if is_open:
        return {
            "ip": ip,
            "port": port,
            "service": get_port_name(port),
            "status": "OPEN",
        }
    return None

def get_targets(target: str) -> list[str]:
    network = ipaddress.ip_network(target, strict=False)
    hosts = [str(ip) for ip in network.hosts()]
    return hosts if hosts else [str(network.network_address)]

def export_csv(results: list[dict], filename: str | Path = BASE_DIR / "report.csv") -> None:
    fieldnames = ["ip", "port", "service", "status"]
    with open(filename, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(results)

def export_html(results: list[dict], filename: str | Path = BASE_DIR / "report.html") -> None:
    rows = ""
    for r in results:
        rows += (
            f"<tr>"
            f"<td>{html.escape(str(r['ip']))}</td>"
            f"<td>{r['port']}</td>"
            f"<td>{html.escape(r['service'])}</td>"
            f"<td>{html.escape(r['status'])}</td>"
            f"</tr>\n"
        )

    page = f"""
    <!DOCTYPE html>
    <html lang="en">
    <head>
        <meta charset="UTF-8">
        <title>Port Scan Report</title>
        <style>
            body {{ font-family: sans-serif; margin: 2rem; }}
            table {{ border-collapse: collapse; width: 100%; }}
            th, td {{ border: 1px solid #ccc; padding: 8px; text-align: left; }}
            th {{ background: #222; color: #fff; }}
        </style>
    </head>
    <body>
        <h1>Port Scan Report</h1>
        <table>
            <thead><tr><th>IP</th><th>Port</th><th>Service</th><th>Status</th></tr></thead>
            <tbody>{rows}</tbody>
        </table>
    </body>
    </html>
    """

    with open(filename, "w", encoding="utf-8") as f:
        f.write(page)    

def scan_targets(targets: list[str], ports: range, num_workers: int = 100) -> list[dict]:
    task_queue: queue.Queue[tuple[str, int]] = queue.Queue()
    results: list[dict] = []
    results_lock = threading.Lock()

    # 1. Enche a fila com todas as combinações (ip, porta)
    for ip in targets:
        for port in ports:
            task_queue.put((ip, port))

    # 2. Função que cada thread worker vai executar
    def worker():
        while True:
            try:
                ip, port = task_queue.get_nowait()
            except queue.Empty:
                break # Fila acabou: encerra thread

            try:
                res = scan_port(ip, port)
                if res:
                    with results_lock: # Só 1 thread altera `results` por vez
                        results.append(res)
            finally:
                task_queue.task_done()

    # 3. Cria e inicia os workers
    threads = []
    for _ in range(num_workers):
        t = threading.Thread(target=worker)
        t.start()
        threads.append(t)

    # 4. Espera todos os workers terminarem antes de devolver os resultados
    for t in threads:
        t.join()

    # 5. Ordena os resultados
    results.sort(key=lambda r: (r["ip"], r["port"]))
    return results

if __name__ == "__main__":
    target = "127.0.0.1"
    ports = range(1, 1025)

    targets = get_targets(target)
    print(f"[*] Starting scan on {target} ({len(targets)} host(s), {len(ports)} ports)...")

    start = time.perf_counter()
    results = scan_targets(targets, ports, num_workers=100)
    elapsed = time.perf_counter() - start

    print(f"[+] Scan finished in {elapsed:.2f}s — {len(results)} open port(s) found.")
    for r in results:
        print(f"    {r['ip']}:{r['port']} ({r['service']}) - {r['status']}")

    csv_path = BASE_DIR / "report.csv"
    html_path = BASE_DIR / "report.html"
    export_csv(results, csv_path)
    export_html(results, html_path)
    print(f"[+] Reports saved: {csv_path} and {html_path}")