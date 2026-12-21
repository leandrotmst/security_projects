# 13. Markdown to Medium / Dev.to Sync Pipeline

Pipeline em Python que lê um `README.md`, faz uma verificação preventiva contra vazamento de credenciais (*secret scanning*), converte o conteúdo para HTML limpo (`markdown`), extrai texto puro e tempo de leitura (`html2text`) e opcionalmente publica como **rascunho (*draft*)** via API ou GitHub Actions.

## Instalação

```bash
pip install markdown html2text requests python-dotenv
```

## Como usar localmente

Gerar apenas o HTML pronto para o **Import a story** do Medium (sem enviar nada para fora):
```bash
python markdown_medium_sync/main.py --input README.md
```

Publicar como **rascunho** no Dev.to (requer `DEVTO_API_KEY` no `.env`):
```bash
python markdown_medium_sync/main.py --input README.md --publish devto
```

Publicar como **rascunho** no Medium (apenas se você já possuir um `MEDIUM_TOKEN` legado no `.env`):
```bash
python markdown_medium_sync/main.py --input README.md --publish medium
```

## Segurança de Dados
- Nenhum token ou credencial fica no código — tudo é lido exclusivamente via variáveis de ambiente / `.env` (ignorado no `.gitignore`) ou **GitHub Actions Secrets**.
- A pasta `output/` é ignorada no `.gitignore`.
- Antes de exportar ou publicar, `scan_for_secrets()` bloqueia o pipeline se encontrar padrões de chaves privadas, tokens do GitHub/AWS ou senhas hardcoded no Markdown.
- Publicações via API são sempre enviadas como **rascunho (`draft`)** para revisão humana.
