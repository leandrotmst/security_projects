import os
import json
import logging
from datetime import datetime
from pathlib import Path
from flask import Flask, session, request, redirect, url_for, render_template

BASE_DIR = Path(__file__).resolve().parent
LOG_FILE = BASE_DIR / "events.log"

event_logger = logging.getLogger("phishing_demo")
event_logger.setLevel(logging.INFO)
if not event_logger.handlers:
    handler = logging.FileHandler(LOG_FILE, encoding="utf-8")
    handler.setFormatter(logging.Formatter("%(message)s"))
    event_logger.addHandler(handler)

app = Flask(__name__)
app.secret_key = os.urandom(24)


@app.after_request
def set_security_headers(response):
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    return response


@app.route("/")
def index():
    if "submission" in session:
        return redirect(url_for("awareness"))
    return redirect(url_for("login"))


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        raw_pass = request.form.get("new-pass", "").strip()
        event = {
            "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            "ip_local": request.remote_addr,
            "browser": request.headers.get("User-Agent", ""),
            "username": request.form.get("username", "").strip(),
            "email": request.form.get("email", "").strip(),
            "password_masked": "*" * len(raw_pass),
            "password_length": len(raw_pass),
        }
        session["submission"] = event
        event_logger.info(json.dumps(event))
        return redirect(url_for("awareness"))
    return render_template("login.html")


@app.route("/awareness", methods=["GET"])
def awareness():
    submission = session.get("submission")
    if not submission:
        return redirect(url_for("login"))

    visible_fields = [
        ("Timestamp", submission.get("timestamp", "")),
        ("Local IP", submission.get("ip_local", "")),
        ("Full Name", submission.get("username", "")),
        ("E-mail", submission.get("email", "")),
        (
            "New Password (Masked)",
            f"{submission.get('password_masked', '')} ({submission.get('password_length', 0)} chars)",
        ),
    ]

    return render_template("awareness.html", visible_fields=visible_fields)


@app.route("/logs", methods=["GET"])
def logs():
    entries = []
    if LOG_FILE.exists():
        with open(LOG_FILE, "r", encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                try:
                    entries.append(json.loads(line))
                except json.JSONDecodeError:
                    continue
    entries.reverse()  # most recent log first
    return render_template("logs.html", entries=entries)


@app.route("/reset", methods=["GET"])
def reset():
    session.pop("submission", None)
    return redirect(url_for("login"))


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000, debug=False)
