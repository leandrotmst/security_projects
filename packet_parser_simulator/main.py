import logging
from pathlib import Path

from scapy.layers.dns import DNS, DNSQR
from scapy.layers.inet import IP, TCP, UDP
from scapy.packet import Packet, Raw
from scapy.utils import rdpcap, wrpcap

BASE_DIR = Path(__file__).resolve().parent
PCAP_FILE = BASE_DIR / "sample_traffic.pcap"
LOG_FILE = BASE_DIR / "ids_alerts.log"


# =============================================================================
# ETAPA 1: GERAR TRÁFEGO SIMULADO (DNS Queries e HTTP Headers)
# =============================================================================

def build_dns_packet(src_ip: str, domain: str, dst_ip: str = "8.8.8.8") -> Packet:
    """Cria um pacote simulado de consulta DNS (UDP/53)."""
    # rd=1 (Recursion Desired), qd=DNSQR(...) (Question Record)
    return IP(src=src_ip, dst=dst_ip) / UDP(dport=53) / DNS(rd=1, qd=DNSQR(qname=domain))


def build_http_packet(src_ip: str, dst_ip: str, method: str, path: str, host: str, user_agent: str,) -> Packet:
    """Cria um pacote simulado de requisição HTTP (TCP/80) com headers."""
    http_payload = (
        f"{method} {path} HTTP/1.1\r\n"
        f"Host: {host}\r\n"
        f"User-Agent: {user_agent}\r\n"
        f"Connection: close\r\n\r\n"
    ).encode("utf-8")
    return IP(src=src_ip, dst=dst_ip) / TCP(dport=80) / Raw(load=http_payload)


def generate_simulated_traffic() -> list[Packet]:
    """Retorna uma lista de pacotes simulados (tráfego normal + suspeito)."""
    return [
        # --- Tráfego DNS normal ---
        build_dns_packet("192.168.1.10", "google.com"),
        build_dns_packet("192.168.1.12", "github.com"),

        # --- Tráfego DNS suspeito (domínio malicioso e DNS tunneling) ---
        build_dns_packet("192.168.1.50", "c2-server.evil-domain.xyz"),
        build_dns_packet(
            "192.168.1.50",
            "4a8f9b2c1e0d7a6b5c4d3e2f1a0b9c8d7e6f5a4b3c2d1e.exfil.evil-domain.xyz",
        ),

        # --- Tráfego HTTP normal ---
        build_http_packet(
            src_ip="192.168.1.10",
            dst_ip="10.0.0.10",
            method="GET",
            path="/index.html",
            host="intranet.local",
            user_agent="Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7)",
        ),

        # --- Tráfego HTTP suspeito (Path Traversal + User-Agent de scanner) ---
        build_http_packet(
            src_ip="192.168.1.50",
            dst_ip="10.0.0.10",
            method="GET",
            path="/../../etc/passwd",
            host="intranet.local",
            user_agent="sqlmap/1.7",
        ),

        # --- Tráfego HTTP suspeito (SQL Injection) ---
        build_http_packet(
            src_ip="198.51.100.42",
            dst_ip="10.0.0.10",
            method="GET",
            path="/login?user=admin' OR 1=1--",
            host="intranet.local",
            user_agent="Nikto/2.5.0",
        ),

        # --- Tráfego HTTP suspeito (tentativa de ler .env) ---
        build_http_packet(
            src_ip="203.0.113.77",
            dst_ip="10.0.0.10",
            method="GET",
            path="/.env",
            host="intranet.local",
            user_agent="curl/8.4.0",
        ),
    ]


# =============================================================================
# ETAPA 2: PARSER DE PACOTES + REGRAS DE IDS (COM LOGGING)
# =============================================================================

SUSPICIOUS_DOMAINS = ("evil-domain.xyz",)
SCANNER_USER_AGENTS = ("sqlmap", "nikto", "masscan", "nmap")
HTTP_ATTACK_SIGNATURES = {
    "Path Traversal": ("../", "..\\"),
    "SQL Injection": ("' or 1=1", "union select", "or 1=1--"),
    "Sensitive File Access": ("/.env", "/etc/passwd", "/.git"),
}


def setup_logger() -> logging.Logger:
    """Configura logger para exibir alertas no terminal e gravar em ids_alerts.log."""
    logger = logging.getLogger("packet_ids")
    logger.setLevel(logging.INFO)

    if not logger.handlers:
        formatter = logging.Formatter("%(asctime)s [%(levelname)s] %(message)s", "%Y-%m-%d %H:%M:%S")

        console_handler = logging.StreamHandler()
        console_handler.setFormatter(formatter)

        file_handler = logging.FileHandler(LOG_FILE, mode="w", encoding="utf-8")
        file_handler.setFormatter(formatter)

        logger.addHandler(console_handler)
        logger.addHandler(file_handler)

    return logger


def parse_dns_packet(pkt: Packet, logger: logging.Logger) -> list[dict]:
    """Inspeciona uma consulta DNS, registra no logger e retorna os eventos estruturados."""
    src_ip = pkt[IP].src
    domain = pkt[DNSQR].qname.decode("utf-8", errors="ignore").rstrip(".")
    events: list[dict] = []

    if len(domain) > 50:
        msg = f"DNS Tunneling suspeito (len={len(domain)}) | domain={domain}"
        logger.critical(f"{msg} | src={src_ip}")
        events.append({"severity": "CRITICAL", "protocol": "DNS", "src_ip": src_ip, "message": msg})

    if any(bad in domain.lower() for bad in SUSPICIOUS_DOMAINS):
        msg = f"Consulta DNS para domínio malicioso | domain={domain}"
        logger.critical(f"{msg} | src={src_ip}")
        events.append({"severity": "CRITICAL", "protocol": "DNS", "src_ip": src_ip, "message": msg})

    if not events:
        msg = f"DNS normal | domain={domain}"
        logger.info(f"{msg} | src={src_ip}")
        events.append({"severity": "INFO", "protocol": "DNS", "src_ip": src_ip, "message": msg})

    return events


def parse_http_packet(pkt: Packet, logger: logging.Logger) -> list[dict]:
    """Inspeciona headers e URL HTTP, registra no logger e retorna os eventos estruturados."""
    src_ip = pkt[IP].src
    payload = pkt[Raw].load.decode("utf-8", errors="ignore")
    lines = payload.split("\r\n")
    if not lines:
        return []

    request_line = lines[0]
    headers: dict[str, str] = {}
    for line in lines[1:]:
        if ":" in line:
            key, value = line.split(":", 1)
            headers[key.strip().lower()] = value.strip()

    host = headers.get("host", "-")
    user_agent = headers.get("user-agent", "-")
    events: list[dict] = []

    if any(scanner in user_agent.lower() for scanner in SCANNER_USER_AGENTS):
        msg = f"Scanner HTTP detectado | host={host} | User-Agent={user_agent}"
        logger.warning(f"{msg} | src={src_ip}")
        events.append({"severity": "WARNING", "protocol": "HTTP", "src_ip": src_ip, "message": msg})

    request_lower = request_line.lower()
    for attack_name, patterns in HTTP_ATTACK_SIGNATURES.items():
        if any(p in request_lower for p in patterns):
            msg = f"Ataque HTTP ({attack_name}) | host={host} | request={request_line}"
            logger.critical(f"{msg} | src={src_ip}")
            events.append({"severity": "CRITICAL", "protocol": "HTTP", "src_ip": src_ip, "message": msg})

    if not events:
        msg = f"HTTP normal | host={host} | request={request_line} | User-Agent={user_agent}"
        logger.info(f"{msg} | src={src_ip}")
        events.append({"severity": "INFO", "protocol": "HTTP", "src_ip": src_ip, "message": msg})

    return events


def run_simulation(save_pcap: bool = True) -> tuple[int, list[dict]]:
    """Executa a simulação completa e retorna (total_pacotes, lista_de_eventos)."""
    logger = setup_logger()
    packets = generate_simulated_traffic()

    if save_pcap:
        wrpcap(str(PCAP_FILE), packets)
        logger.info(f"{len(packets)} pacotes simulados salvos em {PCAP_FILE.name}")
        loaded_packets = rdpcap(str(PCAP_FILE))
    else:
        loaded_packets = packets

    events: list[dict] = []
    for pkt in loaded_packets:
        if pkt.haslayer(DNS) and pkt.haslayer(DNSQR):
            events.extend(parse_dns_packet(pkt, logger))
        elif pkt.haslayer(TCP) and pkt.haslayer(Raw):
            events.extend(parse_http_packet(pkt, logger))

    total_alerts = sum(1 for e in events if e["severity"] in ("WARNING", "CRITICAL"))
    logger.info(
        f"Análise finalizada: {len(loaded_packets)} pacotes inspecionados, {total_alerts} alertas registrados em {LOG_FILE.name}",
    )
    return len(loaded_packets), events


def main() -> None:
    run_simulation(save_pcap=True)


if __name__ == "__main__":
    main()
