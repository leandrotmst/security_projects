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

def detect_brute_force(df: pd.DataFrame, threshold: int = 5, window_minutes: int = 2) -> None:
    """Detecta IPs com muitas falhas de login (EventID 4625) em pouco tempo."""
    # Filtrar linhas com EventID == 4625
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
                print(
                    f"[CRITICAL] Brute Force detectado! IP={ip} | "
                    f"Usuários={users} | Total falhas={len(timestamps)} | "
                    f"Início={timestamps[i]}"
                )
                print(
                    f"[CRITICAL] Brute Force detectado! IP={ip} | "
                    f"Usuários={users} | Total falhas={len(timestamps)} | "
                    f"Início={timestamps[i]}"
                )
                break # evita repetir o mesmo alerta para o mesmo IP


def detect_password_spraying(df: pd.DataFrame, min_users: int = 4) -> None:
    """Detecta IPs testando falhas de login (4625) contra vários usuários diferentes."""
    # 1. Filtrar EventID == 4625 e agrupar por SourceIP
    failed = df[df["EventID"] == 4625]

    for ip, group in failed.groupby("SourceIP"):
        # 2. Contar usuários distintos com `nunique()`
        unique_users = group["User"].nunique()
        
        # 3. Se >= `min_users`, imprimir alerta [CRITICAL]
        if unique_users >= min_users:
            print(f"[CRITICAL]: Várias falhas de login detectadas! IP={ip} ")


def detect_suspicious_success(df: pd.DataFrame) -> None:
    """Detecta login bem-sucedido (4624) de um IP que teve falhas antes ou de madrugada."""
    # 1. Conta quantas falhas (4625) cada IP teve e guarda só os IPs com >= 3
    failed_counts = df[df["EventID"] == 4625]["SourceIP"].value_counts()
    suspicious_ips = failed_counts[failed_counts >= 3].index

    # 2. Logins bem-sucedidos (4624) vindos de algum desses IPs
    success_after_fail = df[(df["EventID"] == 4624) & (df["SourceIP"].isin(suspicious_ips))]

    # 3. Logins bem-sucedidos (4624) de madrugada (antes das 06:00)
    late_logins = df[(df["EventID"] == 4624) & (df["Timestamp"].dt.hour < 6)]

    for _, row in success_after_fail.iterrows():
        print(
            f"[WARNING] Logins after multiple fails detectado! IP={row['SourceIP']} | "
            f"Usuário={row['User']} | "
            f"Horário={row['Timestamp']}"
        )

    for _, row in late_logins.iterrows():
        print(
            f"[WARNING] Suspicious late logins success detectado! IP={row['SourceIP']} | "
            f"Usuários={row['User']} | "
            f"Horário={row['Timestamp']}"
        )
        

def detect_critical_events(df: pd.DataFrame) -> None:
    """Alerta imediatamente para eventos críticos (4740 lockout, 1102 log apagado)."""
    # Filtra Logs com EventID in 4740 e 1102
    critical_events = df[df["EventID"].isin([4740, 1102])] 

    for _, row in critical_events.iterrows():
        event_id = row['EventID']
        if event_id == 4740:
            print(
                f"[WARNING] Account locked out! IP={row['SourceIP']} | "
                f"Usuário={row['User']} | "
                f"Horário={row['Timestamp']}"
            )
        elif event_id == 1102:
            print(
                f"[CRITICAL] Log apagado! IP={row['SourceIP']} | "
                f"Usuário={row['User']} | "
                f"Horário={row['Timestamp']}"
            )


# =============================================================================
# ETAPA 3: VISUALIZAÇÃO (MATPLOTLIB)
# =============================================================================

def plot_failed_logins(df: pd.DataFrame) -> None:
    """Gera um gráfico de barras dos IPs com mais falhas de login (EventID 4625)."""
    # Filtrar EventID == 4625 e contar por SourceIP (`value_counts()`)
    failed_logins = df[df['EventID'] == 4625]["SourceIP"].value_counts().sort_values(ascending=True)
    # Plotar gráfico de barras com título e rótulos nos eixos
    fig, ax = plt.subplots()
    # Data
    ax.barh(failed_logins.index, failed_logins.values, align='center')
    ax.yaxis.set_inverted(True)
    ax.set_xlabel("Failed Login Attempts")
    ax.set_ylabel("Source IP")
    ax.set_title('How many IPs got failed logins?')
    plt.tight_layout()
    plt.show()


# =============================================================================
# ETAPA 4: ORQUESTRAÇÃO
# =============================================================================

def main() -> None:
    # 1. Carregar e normalizar todos os logs
    df = load_all_logs(LOG_FILES_PATH)
    print(f"[*] Total de eventos carregados: {len(df)}")
    print(df.head())

    # 2. Rodar detecções
    detect_brute_force(df)
    detect_password_spraying(df)
    detect_suspicious_success(df)
    detect_critical_events(df)

    # 3. Gerar gráfico
    plot_failed_logins(df)


if __name__ == "__main__":
    main()
