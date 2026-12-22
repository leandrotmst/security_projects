# 13. Markdown to Medium / Dev.to Sync Pipeline

An automated documentation-to-blog pipeline that converts any GitHub `README.md` into clean HTML and metadata with built-in **secret scanning**, optional draft publishing via API, and a **GitHub Actions** workflow.

## Features
- **Preventive Secret Scanning (`scan_for_secrets`):** blocks export/publishing if private keys, GitHub/AWS tokens, or hardcoded credentials are detected in the Markdown.
- **Conversion (`markdown` + `html2text`):** generates styled `output/article.html` (ready for Medium's *Import a story*), rewrites relative links to absolute GitHub URLs, and computes word count, excerpt, and reading time in `output/article_meta.json`.
- **Safe draft publishing:** optional `--publish devto` or `--publish medium` reads tokens strictly from `.env` / GitHub Secrets and always creates drafts (`published=False`).
- **CI Automation:** includes `.github/workflows/sync_markdown.yml` with least-privilege `contents: read` permissions.

## Tech Stack
- `markdown`, `html2text`, `requests`, `python-dotenv`, GitHub Actions

## How to Run
```bash
pip install markdown html2text requests python-dotenv
python markdown_medium_sync/main.py --input README.md
```
