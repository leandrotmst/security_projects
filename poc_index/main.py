import html
import re
from pathlib import Path

import markdown

BASE_DIR = Path(__file__).resolve().parent
ROOT_DIR = BASE_DIR.parent
OUTPUT_HTML = BASE_DIR / "index.html"
REPO_URL = "https://github.com/leandrotmst/security_projects"

IGNORED_DIRS = {".git", ".venv", ".vscode", ".github", "__pycache__"}


# =============================================================================
# ETAPA 1: DESCOBERTA E PARSING (PARA VOCÊ IMPLEMENTAR!)
# =============================================================================

def discover_pocs(root_dir: Path) -> list[dict]:
    """Varre as subpastas de `root_dir`, lê cada README.md e converte para HTML.

    Retorne uma lista de dicionários ordenada por `number` (1..15), onde cada item tem:
        {
            "number": int,       # ex: 1 (extraído do título "# 1. ...", ou 999 se não tiver número)
            "title": str,        # ex: "1. Password Strength Checker & Generator"
            "folder": str,       # ex: "password_manager"
            "body_html": str,    # HTML gerado com markdown.markdown(md_text, extensions=["fenced_code", "tables"])
        }

    Passo a passo sugerido:
    1. Crie `pocs: list[dict] = []`
    2. Percorra `for entry in root_dir.iterdir():`
       - Ignore se não for diretório (`not entry.is_dir()`) ou se `entry.name in IGNORED_DIRS` ou `entry.name.startswith(".")`
       - Verifique se `(entry / "README.md").exists()`
    3. Leia o texto do `README.md` com `.read_text(encoding="utf-8")`
    4. Extraia o título da primeira linha que começar com `#` (removendo `#` e espaços)
    5. Extraia o número inicial do título com regex `re.match(r"^(\d+)\.", title)` (senão use `999`)
    6. Converta o Markdown para HTML com `markdown.markdown(md_text, extensions=["fenced_code", "tables"])`
    7. Adicione o dict em `pocs`
    8. Ordene `pocs.sort(key=lambda p: (p["number"], p["folder"]))` e retorne `pocs`
    """
    pocs: list[dict] = []
    for entry in root_dir.iterdir():
        readme_path = entry/"README.md"
        if not entry.is_dir() or entry.name in IGNORED_DIRS or entry.name.startswith("."):
            continue
        elif readme_path.exists():
            md_text = readme_path.read_text(encoding="utf-8")
            md_title = entry.name
            num = 999
            for line in md_text.splitlines():
                stripped = line.strip()
                if stripped.startswith("#"):
                    candidate = stripped.lstrip("#").strip()
                    if candidate:
                        md_title = candidate
                        m = re.match(r"^(\d+)\.", md_title)
                        num = int(m.group(1)) if m else 999
                        break
            html_content = markdown.markdown(md_text, extensions=["fenced_code", "tables"])
            result = {
                "number": num,
                "title": md_title,
                "folder": entry.name,
                "body_html": html_content,
            }
            pocs.append(result)
        else:
            print(f"[!] Folder '{entry.name}' doesn't have a README.md file")

    pocs.sort(key=lambda p: (p["number"], p["folder"]))
    return pocs

# =============================================================================
# ETAPA 2: GERADOR DO HTML (FRONT-END PRONTO!)
# =============================================================================

def build_index_html(pocs: list[dict]) -> str:
    """Monta a página HTML única com Sidebar clicável, busca em JS e cards dos PoCs."""
    toc_items = []
    cards = []

    for poc in pocs:
        slug = html.escape(poc["folder"])
        title = html.escape(poc["title"])
        github_link = f"{REPO_URL}/tree/main/{slug}"

        toc_items.append(
            f'<li><a href="#{slug}" data-search="{title.lower()} {slug.lower()}">{title}</a></li>'
        )
        cards.append(
            f"""
            <article class="poc-card" id="{slug}" data-search="{title.lower()} {slug.lower()}">
                <div class="poc-toolbar">
                    <span class="folder-badge">{slug}/</span>
                    <a class="github-btn" href="{github_link}" target="_blank" rel="noopener">
                        View Source on GitHub &rarr;
                    </a>
                </div>
                <div class="markdown-body">
                    {poc["body_html"]}
                </div>
            </article>
            """
        )

    return f"""
        <!DOCTYPE html>
        <html lang="en">
        <head>
            <meta charset="UTF-8">
            <meta name="viewport" content="width=device-width, initial-scale=1.0">
            <title>Cybersecurity PoC Index ({len(pocs)} Projects)</title>
            <style>
                :root {{
                    --bg: #0d1117;
                    --surface: #161b22;
                    --border: #30363d;
                    --text: #e6edf3;
                    --muted: #8b949e;
                    --accent: #58a6ff;
                    --green: #3fb950;
                }}
                * {{ box-sizing: border-box; }}
                html {{ scroll-behavior: smooth; }}
                body {{
                    margin: 0;
                    font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
                    background: var(--bg);
                    color: var(--text);
                    line-height: 1.6;
                }}
                .layout {{
                    display: grid;
                    grid-template-columns: 300px 1fr;
                    min-height: 100vh;
                }}
                aside {{
                    background: var(--surface);
                    border-right: 1px solid var(--border);
                    padding: 1.5rem 1.25rem;
                    position: sticky;
                    top: 0;
                    height: 100vh;
                    overflow-y: auto;
                }}
                aside h1 {{
                    font-size: 1.15rem;
                    margin: 0 0 0.25rem;
                }}
                .count {{
                    font-size: 0.85rem;
                    color: var(--muted);
                    margin-bottom: 1rem;
                }}
                #search {{
                    width: 100%;
                    padding: 0.55rem 0.75rem;
                    border-radius: 8px;
                    border: 1px solid var(--border);
                    background: var(--bg);
                    color: var(--text);
                    margin-bottom: 1rem;
                    font-size: 0.9rem;
                }}
                #search:focus {{
                    outline: none;
                    border-color: var(--accent);
                }}
                .toc {{
                    list-style: none;
                    padding: 0;
                    margin: 0;
                    display: flex;
                    flex-direction: column;
                    gap: 0.3rem;
                }}
                .toc a {{
                    display: block;
                    padding: 0.45rem 0.65rem;
                    border-radius: 6px;
                    color: var(--muted);
                    text-decoration: none;
                    font-size: 0.88rem;
                    transition: background 0.15s, color 0.15s;
                }}
                .toc a:hover {{
                    background: rgba(88, 166, 255, 0.12);
                    color: var(--text);
                }}
                main {{
                    padding: 2rem 2.5rem;
                    max-width: 960px;
                    width: 100%;
                }}
                .poc-card {{
                    background: var(--surface);
                    border: 1px solid var(--border);
                    border-radius: 12px;
                    padding: 1.5rem 1.75rem;
                    margin-bottom: 1.5rem;
                }}
                .poc-toolbar {{
                    display: flex;
                    justify-content: space-between;
                    align-items: center;
                    gap: 0.75rem;
                    margin-bottom: 1rem;
                    padding-bottom: 0.75rem;
                    border-bottom: 1px solid var(--border);
                }}
                .folder-badge {{
                    font-family: ui-monospace, SFMono-Regular, Menlo, monospace;
                    font-size: 0.82rem;
                    color: var(--green);
                    background: rgba(63, 185, 80, 0.12);
                    padding: 0.2rem 0.6rem;
                    border-radius: 6px;
                }}
                .github-btn {{
                    font-size: 0.85rem;
                    font-weight: 600;
                    color: var(--accent);
                    text-decoration: none;
                }}
                .github-btn:hover {{ text-decoration: underline; }}
                .markdown-body h1 {{ font-size: 1.45rem; margin-top: 0; }}
                .markdown-body h2 {{ font-size: 1.1rem; color: var(--accent); margin-top: 1.25rem; }}
                .markdown-body pre {{
                    background: var(--bg);
                    border: 1px solid var(--border);
                    padding: 0.9rem 1rem;
                    border-radius: 8px;
                    overflow-x: auto;
                }}
                .markdown-body code {{
                    font-family: ui-monospace, SFMono-Regular, Menlo, monospace;
                    font-size: 0.88em;
                }}
                .markdown-body a {{ color: var(--accent); }}
                .hidden {{ display: none !important; }}
                @media (max-width: 820px) {{
                    .layout {{ grid-template-columns: 1fr; }}
                    aside {{ position: static; height: auto; border-right: none; border-bottom: 1px solid var(--border); }}
                    main {{ padding: 1.25rem; }}
                }}
            </style>
        </head>
        <body>
            <div class="layout">
                <aside>
                    <h1>Security PoC Index</h1>
                    <div class="count"><span id="visible-count">{len(pocs)}</span> of {len(pocs)} projects</div>
                    <input type="search" id="search" placeholder="Filter by keyword (e.g. flask, scapy)...">
                    <ul class="toc" id="toc">
                        {"".join(toc_items)}
                    </ul>
                </aside>
                <main id="cards">
                    {"".join(cards)}
                </main>
            </div>

            <script>
                const searchInput = document.getElementById("search");
                const cards = document.querySelectorAll(".poc-card");
                const tocLinks = document.querySelectorAll("#toc li");
                const visibleCount = document.getElementById("visible-count");

                searchInput.addEventListener("input", () => {{
                    const q = searchInput.value.trim().toLowerCase();
                    let shown = 0;

                    cards.forEach((card, idx) => {{
                        const text = (card.dataset.search + " " + card.textContent).toLowerCase();
                        const match = !q || text.includes(q);
                        card.classList.toggle("hidden", !match);
                        tocLinks[idx].classList.toggle("hidden", !match);
                        if (match) shown += 1;
                    }});

                    visibleCount.textContent = shown;
                }});
            </script>
        </body>
        </html>
    """


# =============================================================================
# ETAPA 3: ORQUESTRAÇÃO (PARA VOCÊ IMPLEMENTAR!)
# =============================================================================

def main() -> None:
    """Chama discover_pocs(ROOT_DIR), gera o HTML com build_index_html e salva em OUTPUT_HTML."""
    pocs = discover_pocs(ROOT_DIR)
    page_html = build_index_html(pocs)
    OUTPUT_HTML.write_text(page_html, encoding="utf-8")
    print(f"N of PoCs: {len(pocs)} - Path:{OUTPUT_HTML}")

if __name__ == "__main__":
    main()
