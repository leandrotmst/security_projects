# 15. Proof of Concept Index Page

An automated Python static-site generator that scans every project folder in this repository, parses each `README.md` from Markdown to HTML, and builds a single searchable **Proof of Concept Index Page** (`poc_index/index.html`).

## Features
- **Automatic PoC discovery (`discover_pocs`):** scans repository subdirectories, ignores hidden folders (`.git`, `.venv`, `.github`), extracts project numbers and titles, and sorts PoCs in numerical order (`1`–`15`).
- **Markdown-to-HTML rendering:** converts every project's `README.md` (including fenced code blocks and tables) via the `markdown` library.
- **Interactive single-page index (`index.html`):** includes a sticky clickable Table of Contents sidebar, real-time JavaScript search/filter, and direct links to each project's source folder on GitHub.

## Tech Stack
- `markdown`, `pathlib`, `re`, `html`
- HTML5, CSS3, Vanilla JavaScript

## How to Run
```bash
pip install markdown
python poc_index/main.py
```
Then open `poc_index/index.html` in your browser.
