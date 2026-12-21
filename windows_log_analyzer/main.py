import glob
import re
from pathlib import Path

import matplotlib.pyplot as plt
import pandas as pd

BASE_DIR = Path(__file__).resolve().parent
LOG_FILES_PATH = BASE_DIR / "sample_logs"

COLUMNS = ["Timestamp", "EventID", "Level", "User", "SourceIP", "Message"]

# =============================================================================
# ETAPA 1: LEITURA E NORMALIZAÇÃO (cada arquivo -> DataFrame com as 6 colunas)
# =============================================================================

# Dica: confira a ordem exata dos campos em sample_logs/win_security_day1.log
LOG_PATTERN = re.compile(
    r"(?P<Timestamp>\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2})\s+"
    r"EventID=(?P<EventID>\d+)\s+"
    r"Level=(?P<Level>\S+)\s+"
    r"User=(?P<User>\S+)\s+"
    r"SourceIP=(?P<SourceIP>\S+)\s+"
    r'Message="(?P<Message>[^"]+)"'
)

# Dica: confira a ordem exata em sample_logs/win_security_day4.txt
# ([Timestamp] [Level] EventID: ... | User: ... | IP: ... | Msg: ...)
TXT_PATTERN = re.compile(
    r"\[(?P<Timestamp>[^\]]+)\]\s+"
    r"\[(?P<Level>[^\]]+)\]\s+"
    r"EventID:\s*(?P<EventID>\d+)\s*\|\s*"
    r"User:\s*(?P<User>\S+)\s*\|\s*"
    r"IP:\s*(?P<SourceIP>\S+)\s*\|\s*"
    r"Msg:\s*(?P<Message>.+)"
)


def parse_csv(file_path: Path) -> pd.DataFrame:
    """Lê um arquivo .csv e retorna um DataFrame com as colunas padrão."""
    content = pd.read_csv(file_path)
    if content.empty:
        raise ValueError("File is empty.")
    return content[COLUMNS]


def parse_text_file(file_path: Path, pattern: re.Pattern) -> pd.DataFrame:
    """Lê um arquivo .log ou .txt linha por linha usando a regex informada."""
    # 1. Criar uma lista vazia `rows = []`
    rows = []
    # 2. Abrir `file_path` com encoding="utf-8" e percorrer linha por linha
    with open(file=file_path, mode="r", encoding="utf-8") as f:
        for line in f:
            # 3. Aplicar `pattern.match(line.strip())`
            match = pattern.match(line.strip())
            if match:
                # 4. Se der match, adicionar `match.groupdict()` em `rows`
                rows.append(match.groupdict())
    # 5. Retornar `pd.DataFrame(rows, columns=COLUMNS)`
    return pd.DataFrame(rows, columns=COLUMNS)


def load_file(file_path: Path) -> pd.DataFrame | None:
    """Escolhe o parser certo pela extensão (.csv, .log, .txt). Returns file_content with DataFrame value"""
    file_type = file_path.suffix.lower()
    if file_type == ".csv":
        file_content = parse_csv(file_path)
        return file_content
    elif file_type == ".log":
        file_content = parse_text_file(file_path, LOG_PATTERN)
        return file_content
    elif file_type == ".txt":
        file_content = parse_text_file(file_path, TXT_PATTERN)
        return file_content
    else:
        return None


def load_all_logs(folder: Path) -> pd.DataFrame:
    """Encontra todos os arquivos na pasta, lê cada um e junta em 1 DataFrame."""
    # 1. Listar arquivos da pasta com 
    list_files = glob.glob("*", root_dir=folder)
    # 2. Para cada arquivo guardar os DataFrames válidos numa lista
    dfs: list[pd.DataFrame] = []
    for file in list_files:
        file_content = load_file(folder / file)
        if file_content is not None:
            dfs.append(file_content)
    # 3. Juntar todos com `pd.concat(dfs, ignore_index=True)`
    df = pd.concat(dfs, ignore_index=True)
    # 4. Converter tipos:
    df["Timestamp"] = pd.to_datetime(df["Timestamp"])
    df["EventID"] = df["EventID"].astype(int)
    # 5. Ordenar por Timestamp
    df = df.sort_values("Timestamp").reset_index(drop=True)
    # 6. Retornar `df`
    return df


# =============================================================================
# ETAPA 2: ANÁLISE / REGRAS DE DETECÇÃO (SIEM)
# =============================================================================

def detect_brute_force(df: pd.DataFrame, threshold: int = 5, window_minutes: int = 2) -> list[dict]:
    """Detecta IPs com muitas falhas de login (EventID 4625) em pouco tempo."""
    # Filtrar linhas com EventID == 4625
    alerts: list[dict] = []
    failed = df[df["EventID"] == 4625]
    window = pd.Timedelta(minutes=window_minutes)
    # Agrupar por SourceIP
    for ip, group in failed.groupby("SourceIP"):
        timestamps = group["Timestamp"].tolist()

        # Se menos falhas que o limite total, não checa
        if len(timestamps) < threshold:
            continue

        # Compara a 1 falha com a 5, a 2 com a 6, etc
        for i in range(len(timestamps) - threshold + 1):
            if timestamps[i + threshold - 1] - timestamps[i] <= window:
                users = group["User"].unique().tolist()
                alerts.append({
                    "severity": "CRITICAL",
                    "rule": "Brute Force",
                    "details": f"IP={ip} | Users={users} | Total fails={len(timestamps)} | Start={timestamps[i]}"
                })
                break # evita repetir o mesmo alerta para o mesmo IP

    return alerts


def detect_password_spraying(df: pd.DataFrame, min_users: int = 4) -> list[dict]:
    """Detecta IPs testando falhas de login (4625) contra vários usuários diferentes."""
    # 1. Filtrar EventID == 4625 e agrupar por SourceIP
    alerts: list[dict] = []
    failed = df[df["EventID"] == 4625]

    for ip, group in failed.groupby("SourceIP"):
        # 2. Contar usuários distintos com `nunique()`
        unique_users = group["User"].nunique()
        
        # 3. Se >= `min_users`, imprimir alerta [CRITICAL]
        if unique_users >= min_users:
            alerts.append({
                "severity": "CRITICAL",
                "rule": "Password Spraying",
                "details": f"IP={ip} | Distinct users targeted={unique_users}"
            })
    return alerts


def detect_suspicious_success(df: pd.DataFrame) -> list[dict]:
    """Detecta login bem-sucedido (4624) de um IP que teve falhas antes ou de madrugada."""
    # 1. Conta quantas falhas (4625) cada IP teve e guarda só os IPs com >= 3
    alerts: list[dict] = []
    failed_counts = df[df["EventID"] == 4625]["SourceIP"].value_counts()
    suspicious_ips = failed_counts[failed_counts >= 3].index

    # 2. Logins bem-sucedidos (4624) vindos de algum desses IPs
    success_after_fail = df[(df["EventID"] == 4624) & (df["SourceIP"].isin(suspicious_ips))]

    # 3. Logins bem-sucedidos (4624) de madrugada (antes das 06:00)
    late_logins = df[(df["EventID"] == 4624) & (df["Timestamp"].dt.hour < 6)]

    for _, row in success_after_fail.iterrows():
        alerts.append({
            "severity": "WARNING",
            "rule": "Login After Failed Attempts",
            "details": f"IP={row['SourceIP']} | User={row['User']} | Time={row['Timestamp']}",
        })

    for _, row in late_logins.iterrows():
        alerts.append({
            "severity": "WARNING",
            "rule": "Late-Night Login",
            "details": f"IP={row['SourceIP']} | User={row['User']} | Time={row['Timestamp']}",
        })

    return alerts


def detect_critical_events(df: pd.DataFrame) -> list[dict]:
    """Alerta imediatamente para eventos críticos (4740 lockout, 1102 log apagado)."""
    alerts: list[dict] = []
    critical_events = df[df["EventID"].isin([4740, 1102])]

    for _, row in critical_events.iterrows():
        event_id = row["EventID"]
        if event_id == 4740:
            alerts.append({
                "severity": "WARNING",
                "rule": "Account Lockout (4740)",
                "details": f"IP={row['SourceIP']} | User={row['User']} | Time={row['Timestamp']}",
            })
        elif event_id == 1102:
            alerts.append({
                "severity": "CRITICAL",
                "rule": "Audit Log Cleared (1102)",
                "details": f"IP={row['SourceIP']} | User={row['User']} | Time={row['Timestamp']}",
            })

    return alerts


# =============================================================================
# ETAPA 3: VISUALIZAÇÃO (MATPLOTLIB)
# =============================================================================

def plot_failed_logins(df: pd.DataFrame, save_path: Path | None = None) -> None:
    """Gera um gráfico de barras dos IPs com mais falhas de login (EventID 4625).

    Se `save_path` for informado (ex: uso no Flask), salva a imagem em modo headless
    sem abrir janela GUI. Caso contrário, exibe o gráfico com `plt.show()`.
    """
    failed_logins = (
        df[df["EventID"] == 4625]["SourceIP"].value_counts().sort_values(ascending=True)
    )

    if save_path is not None:
        from matplotlib.backends.backend_agg import FigureCanvasAgg
        from matplotlib.figure import Figure

        fig = Figure(figsize=(8, 4.5))
        FigureCanvasAgg(fig)
        ax = fig.subplots()
        ax.barh(failed_logins.index, failed_logins.values, align="center")
        ax.set_xlabel("Failed Login Attempts")
        ax.set_ylabel("Source IP")
        ax.set_title("Failed Logins by Source IP (EventID 4625)")
        fig.tight_layout()
        save_path.parent.mkdir(parents=True, exist_ok=True)
        fig.savefig(save_path, dpi=120)
        return

    fig, ax = plt.subplots()
    ax.barh(failed_logins.index, failed_logins.values, align="center")
    ax.set_xlabel("Failed Login Attempts")
    ax.set_ylabel("Source IP")
    ax.set_title("Failed Logins by Source IP (EventID 4625)")
    plt.tight_layout()
    plt.show()


# =============================================================================
# ETAPA 4: ORQUESTRAÇÃO
# =============================================================================

def run_analysis(folder: Path = LOG_FILES_PATH) -> tuple[pd.DataFrame, list[dict]]:
    """Carrega todos os logs e retorna o DataFrame unificado e a lista de alertas."""
    df = load_all_logs(folder)
    alerts = (
        detect_brute_force(df)
        + detect_password_spraying(df)
        + detect_suspicious_success(df)
        + detect_critical_events(df)
    )
    return df, alerts


def main() -> None:
    df, alerts = run_analysis(LOG_FILES_PATH)
    print(f"[*] Total de eventos carregados: {len(df)}")
    print(df.head())
    print(f"\n[*] Alertas detectados ({len(alerts)}):")
    for alert in alerts:
        print(f"  [{alert['severity']}] {alert['rule']} — {alert['details']}")

    plot_failed_logins(df)


if __name__ == "__main__":
    main()
