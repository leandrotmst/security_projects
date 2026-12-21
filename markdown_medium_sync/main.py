import argparse
import html
import json
import math
import os
import re
from pathlib import Path

import html2text
import markdown
import requests
from dotenv import load_dotenv

BASE_DIR = Path(__file__).resolve().parent
ROOT_DIR = BASE_DIR.parent
DEFAULT_OUTPUT_DIR = BASE_DIR / "output"

# Carrega variáveis do .env local (nunca faça commit do .env!)
load_dotenv(ROOT_DIR / ".env")

SECRET_PATTERNS = {
    "Private Key": re.compile(r"-----BEGIN [A-Z ]+PRIVATE KEY-----"),
    "AWS Access Key": re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    "GitHub Token": re.compile(r"\bgh[pousr]_[A-Za-z0-9_]{20,}\b"),
    "Generic API Token Assignment": re.compile(
        r"(?i)(api[_-]?key|secret[_-]?key|access[_-]?token|password)\s*[:=]\s*['\"][^'\"]{8,}['\"]"
    ),
}


def scan_for_secrets(content: str) -> list[str]:
    """Verifica padrões comuns de credenciais/chaves antes de exportar ou publicar."""
    findings: list[str] = []
    for label, pattern in SECRET_PATTERNS.items():
        if pattern.search(content):
            findings.append(label)
    return findings


def extract_title(md_text: str, fallback: str) -> str:
    """Extrai o primeiro título Markdown (# ou ##) do documento."""
    for line in md_text.splitlines():
        stripped = line.strip()
        if stripped.startswith("#"):
            title = stripped.lstrip("#").strip()
            if title:
                return title
    return fallback


def rewrite_relative_links(md_text: str, repo_url: str, branch: str = "main") -> str:
    """Converte links relativos [texto](caminho) em URLs absolutas do repositório GitHub."""
    if not repo_url:
        return md_text

    base_blob = f"{repo_url.rstrip('/')}/blob/{branch}/"

    def _replace(match: re.Match) -> str:
        label, target = match.group(1), match.group(2)
        if target.startswith(("http://", "https://", "mailto:", "#")):
            return match.group(0)
        clean_target = target.lstrip("./")
        return f"[{label}]({base_blob}{clean_target})"

    return re.sub(r"\[([^\]]+)\]\(([^)]+)\)", _replace, md_text)


def convert_markdown_to_article(
    md_path: Path,
    repo_url: str = "",
) -> dict:
    """Converte um arquivo Markdown em HTML limpo + resumo em texto puro e metadados."""
    raw_md = md_path.read_text(encoding="utf-8")

    # 1. Bloqueia exportação se detectar possível vazamento de credencial
    leaks = scan_for_secrets(raw_md)
    if leaks:
        raise ValueError(
            f"Exportação bloqueada por segurança! Possível dado sensível detectado: {', '.join(leaks)}"
        )

    processed_md = rewrite_relative_links(raw_md, repo_url=repo_url)
    title = extract_title(processed_md, fallback=md_path.stem.replace("_", " ").title())

    # 2. Markdown -> HTML (com suporte a blocos de código e tabelas)
    body_html = markdown.markdown(
        processed_md,
        extensions=["fenced_code", "tables", "nl2br"],
    )

    # 3. HTML -> texto puro com html2text para resumo e tempo de leitura
    text_maker = html2text.HTML2Text()
    text_maker.ignore_links = True
    text_maker.ignore_images = True
    plain_text = text_maker.handle(body_html).strip()

    words = plain_text.split()
    word_count = len(words)
    reading_time_min = max(1, math.ceil(word_count / 200))
    excerpt = " ".join(words[:35]) + ("..." if word_count > 35 else "")

    full_html = f"""
        <!DOCTYPE html>
        <html lang="en">
        <head>
            <meta charset="UTF-8">
            <meta name="viewport" content="width=device-width, initial-scale=1.0">
            <meta name="description" content="{html.escape(excerpt)}">
            <title>{html.escape(title)}</title>
            <style>
                body {{ font-family: Georgia, serif; max-width: 760px; margin: 2.5rem auto; padding: 0 1.25rem; line-height: 1.7; color: #222; }}
                h1, h2, h3 {{ font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif; }}
                pre {{ background: #f4f4f4; padding: 1rem; overflow-x: auto; border-radius: 6px; }}
                code {{ font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 0.92em; }}
                table {{ border-collapse: collapse; width: 100%; margin: 1.25rem 0; }}
                th, td {{ border: 1px solid #ddd; padding: 8px; text-align: left; }}
                .meta {{ color: #666; font-size: 0.9rem; margin-bottom: 1.5rem; font-family: sans-serif; }}
            </style>
        </head>
        <body>
            <article>
                <div class="meta">{word_count} words &middot; ~{reading_time_min} min read</div>
                {body_html}
            </article>
        </body>
        </html>
    """

    return {
        "title": title,
        "markdown": processed_md,
        "body_html": body_html,
        "full_html": full_html,
        "excerpt": excerpt,
        "word_count": word_count,
        "reading_time_min": reading_time_min,
    }


def save_outputs(article: dict, output_dir: Path) -> tuple[Path, Path]:
    """Salva o HTML gerado e os metadados em JSON na pasta de saída."""
    output_dir.mkdir(parents=True, exist_ok=True)
    html_path = output_dir / "article.html"
    meta_path = output_dir / "article_meta.json"

    html_path.write_text(article["full_html"], encoding="utf-8")
    meta = {
        "title": article["title"],
        "word_count": article["word_count"],
        "reading_time_min": article["reading_time_min"],
        "excerpt": article["excerpt"],
    }
    meta_path.write_text(json.dumps(meta, indent=2, ensure_ascii=False), encoding="utf-8")
    return html_path, meta_path


def publish_devto_draft(article: dict, tags: list[str]) -> str:
    """Envia o artigo como RASCUNHO (published=False) para a API do Dev.to usando DEVTO_API_KEY."""
    api_key = os.getenv("DEVTO_API_KEY", "").strip()
    if not api_key:
        raise RuntimeError("DEVTO_API_KEY não configurada no ambiente/.env.")

    payload = {
        "article": {
            "title": article["title"],
            "published": False,  # Sempre rascunho por segurança
            "body_markdown": article["markdown"],
            "tags": tags[:4],
        }
    }
    response = requests.post(
        "https://dev.to/api/articles",
        headers={"api-key": api_key, "Content-Type": "application/json"},
        json=payload,
        timeout=15,
    )
    response.raise_for_status()
    return response.json().get("url", "(draft created)")


def publish_medium_draft(article: dict, tags: list[str]) -> str:
    """Envia como RASCUNHO para a API legada do Medium (requer MEDIUM_TOKEN existente)."""
    token = os.getenv("MEDIUM_TOKEN", "").strip()
    if not token:
        raise RuntimeError(
            "MEDIUM_TOKEN não configurado. Dica: use o arquivo output/article.html com o 'Import a story' do Medium."
        )

    headers = {
        "Authorization": f"Bearer {token}",
        "Content-Type": "application/json",
        "Accept": "application/json",
    }
    me_resp = requests.get("https://api.medium.com/v1/me", headers=headers, timeout=15)
    me_resp.raise_for_status()
    user_id = me_resp.json()["data"]["id"]

    post_resp = requests.post(
        f"https://api.medium.com/v1/users/{user_id}/posts",
        headers=headers,
        json={
            "title": article["title"],
            "contentFormat": "html",
            "content": article["body_html"],
            "tags": tags[:5],
            "publishStatus": "draft",  # Sempre rascunho por segurança
        },
        timeout=15,
    )
    post_resp.raise_for_status()
    return post_resp.json()["data"].get("url", "(draft created)")


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Converte README.md em artigo HTML limpo (Medium/Dev.to) com verificação de secrets."
    )
    parser.add_argument(
        "--input",
        type=Path,
        default=ROOT_DIR / "README.md",
        help="Caminho do arquivo Markdown de entrada (padrão: README.md da raiz).",
    )
    parser.add_argument(
        "--output-dir",
        type=Path,
        default=DEFAULT_OUTPUT_DIR,
        help="Pasta de saída para article.html e article_meta.json.",
    )
    parser.add_argument(
        "--repo-url",
        default=os.getenv("GITHUB_REPO_URL", ""),
        help="URL base do repositório GitHub para reescrever links relativos (opcional).",
    )
    parser.add_argument(
        "--publish",
        choices=["none", "devto", "medium"],
        default="none",
        help="Publica como rascunho na plataforma escolhida (padrão: none — apenas gera HTML local).",
    )
    parser.add_argument(
        "--tags",
        default="python,cybersecurity,infosec,programming",
        help="Tags separadas por vírgula.",
    )
    args = parser.parse_args()

    if not args.input.exists():
        raise FileNotFoundError(f"Arquivo não encontrado: {args.input}")

    article = convert_markdown_to_article(args.input, repo_url=args.repo_url)
    html_path, meta_path = save_outputs(article, args.output_dir)

    print(f"[+] Título: {article['title']}")
    print(f"[+] Palavras: {article['word_count']} (~{article['reading_time_min']} min read)")
    print(f"[+] HTML salvo em: {html_path}")
    print(f"[+] Metadados salvos em: {meta_path}")

    tags = [t.strip() for t in args.tags.split(",") if t.strip()]
    if args.publish == "devto":
        url = publish_devto_draft(article, tags)
        print(f"[+] Rascunho enviado ao Dev.to: {url}")
    elif args.publish == "medium":
        url = publish_medium_draft(article, tags)
        print(f"[+] Rascunho enviado ao Medium: {url}")


if __name__ == "__main__":
    main()
