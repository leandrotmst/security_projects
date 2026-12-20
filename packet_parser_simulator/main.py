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


def parse_dns_packet(pkt: Packet, logger: logging.Logger) -> int:
    """Inspeciona uma consulta DNS e registra alertas de domínio suspeito ou DNS tunneling.
    Retorna a quantidade de alertas identificados."""
    src_ip = pkt[IP].src
    domain = pkt[DNSQR].qname.decode("utf-8", errors="ignore").rstrip(".")
    alerts = 0

    if len(domain) > 50:
        logger.critical(
            f"DNS Tunneling suspeito | src={src_ip} | len={len(domain)} | domain={domain}",
        )
        alerts += 1

    if any(bad in domain.lower() for bad in SUSPICIOUS_DOMAINS):
        logger.critical(f"Consulta DNS para domínio malicioso | src={src_ip} | domain={domain}")
        alerts += 1

    if alerts == 0:
        logger.info(f"DNS normal | src={src_ip} | domain={domain}")

    return alerts


def parse_http_packet(pkt: Packet, logger: logging.Logger) -> int:
    """Inspeciona headers e URL HTTP e registra alertas de padrões suspeitos.
    Retorna a quantidade de alertas identificados."""
    src_ip = pkt[IP].src
    payload = pkt[Raw].load.decode("utf-8", errors="ignore")
    lines = payload.split("\r\n")
    if not lines:
        return 0

    request_line = lines[0]
    headers: dict[str, str] = {}
    for line in lines[1:]:
        if ":" in line:
            key, value = line.split(":", 1)
            headers[key.strip().lower()] = value.strip()

    host = headers.get("host", "-")
    user_agent = headers.get("user-agent", "-")
    alerts = 0

    if any(scanner in user_agent.lower() for scanner in SCANNER_USER_AGENTS):
        logger.warning(
            f"Scanner HTTP detectado | src={src_ip} | host={host} | User-Agent={user_agent}",
        )
        alerts += 1

    request_lower = request_line.lower()
    for attack_name, patterns in HTTP_ATTACK_SIGNATURES.items():
        if any(p in request_lower for p in patterns):
            logger.critical(
                f"Ataque HTTP ({attack_name}) | src={src_ip} | host={host} | request={request_line}",
            )
            alerts += 1

    if alerts == 0:
        logger.info(
            f"HTTP normal | src={src_ip} | host={host} | request={request_line} | User-Agent={user_agent}",
        )

    return alerts


def main() -> None:
    logger = setup_logger()

    packets = generate_simulated_traffic()
    wrpcap(str(PCAP_FILE), packets)
    logger.info(f"{len(packets)} pacotes simulados salvos em {PCAP_FILE.name}")

    loaded_packets = rdpcap(str(PCAP_FILE))
    total_alerts = 0

    for pkt in loaded_packets:
        if pkt.haslayer(DNS) and pkt.haslayer(DNSQR):
            total_alerts += parse_dns_packet(pkt, logger)
        elif pkt.haslayer(TCP) and pkt.haslayer(Raw):
            total_alerts += parse_http_packet(pkt, logger)

    logger.info(
        f"Análise finalizada: {len(loaded_packets)} pacotes inspecionados, {total_alerts} alertas registrados em {LOG_FILE.name}",
    )


if __name__ == "__main__":
    main()
