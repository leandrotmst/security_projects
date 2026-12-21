import subprocess
import socket
import queue
import threading

def check_ping(host: str) -> bool:
    try:
        result = subprocess.run(
            ["ping", "-c", "1", host],
            capture_output=True,
            text=True,
            timeout=5
        )
        return result.returncode == 0
    except subprocess.TimeoutExpired:
        return False

def check_macos_firewall() -> str:
    result = subprocess.run(
        ["/usr/libexec/ApplicationFirewall/socketfilterfw", "--getglobalstate"],
        capture_output=True,
        text=True
    )
    return result.stdout.strip() or "Unknown"

def test_outbound_port(host: str, port: int, timeout: float = 3.0) -> dict:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.settimeout(timeout)
        try:
            s.connect((host, port))
            return {
                "port": port,
                "status": "ALLOWED"
            }
        except TimeoutError:
            return {
                "port": port,
                "status": "Filtered (TIMEOUT)"
            }
        except ConnectionRefusedError:
            return {
                "port": port,
                "status": "REJECTED"
            }
        except OSError as e:
            return {
                "port": port,
                "status": f"ERROR ({e.strerror})"
            }

def b_scan_targets(host: str, ports: list[int], max_workers: int = 10) -> list[dict]:
    task_queue: queue.Queue[tuple[str, int]] = queue.Queue()
    results: list[dict] = []
    results_lock = threading.Lock()
    
    for port in ports:
        task_queue.put((host, port))

    # 2. Função que cada thread worker vai executar
    def worker():
        while True:
            try:
                ip, port = task_queue.get_nowait()
            except queue.Empty:
                break # Fila acabou: encerra thread

            try:
                res = test_outbound_port(ip, port)
                if res:
                    with results_lock: # Só 1 thread altera `results` por vez
                        results.append(res)
            finally:
                task_queue.task_done()

    # 3. Cria e inicia os workers
    threads = []
    for _ in range(max_workers):
        t = threading.Thread(target=worker)
        t.start()
        threads.append(t)

    # 4. Espera todos os workers terminarem antes de devolver os resultados
    for t in threads:
        t.join()

    # 5. Ordena os resultados
    results.sort(key=lambda r: r["port"])
    return results


if __name__ == '__main__':
    host="portquiz.net"
    PORTS = [21, 22, 23, 25, 53, 80, 110, 143, 443, 445, 587, 3389, 8080, 8443]

    print(f"[*] Local macOS Firewall status: {check_macos_firewall()}")
    icmp_ok = check_ping(host)
    print(f"[*] ICMP (ping) to {host}: {'ALLOWED' if icmp_ok else 'BLOCKED/NO RESPONSE'}")
    print(f"[*] Testing {len(PORTS)} outbound TCP ports on {host}...\n")
    
    results = b_scan_targets(host, PORTS)
    for result in results:
        print(f"Port {result['port']:>5}/tcp -> {result['status']}")

    allowed = [result["port"] for result in results if result['status']=="ALLOWED"]
    print(f"\n[+] Summary: {len(allowed)/len(PORTS):.0%} outbound ports ALLOWED: {allowed}")