# 12. Personal Website for Tools & Reports

A responsive dark-themed static portfolio website ready for **GitHub Pages** or **Netlify**, featuring a personal bio/resume page and a filterable catalog of all developed security tools.

## Features
- **`index.html` (About & Resume):** introduction, technical stack chips, experience/education sections, social links (GitHub, LinkedIn, Instagram, Email), and PDF resume download button (`assets/curriculo.pdf`).
- **`tools.html` (Tools Catalog):** interactive JavaScript category filter (*Network & Recon*, *Defense & SIEM*, *Web & Awareness*, *Forensics & Utils*) linking directly to every project in the repository.
- **`styles.css`:** custom dark cybersecurity theme with zero external build dependencies.

## Tech Stack
- HTML5, CSS3, Vanilla JavaScript

## How to Preview Locally
```bash
python3 -m http.server 8000 --directory personal_website
```
Open `http://127.0.0.1:8000`. To deploy for free, publish `personal_website/` on **Netlify** or **GitHub Pages**.
