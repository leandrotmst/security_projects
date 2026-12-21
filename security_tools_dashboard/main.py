import os
import sqlite3
from datetime import datetime
from functools import wraps
from pathlib import Path
import logging

from flask import Flask, flash, redirect, render_template, request, session, url_for
from werkzeug.security import check_password_hash, generate_password_hash


BASE_DIR = Path(__file__).resolve().parent
DB_PATH = BASE_DIR / "users.db"

import sys
ROOT_DIR = BASE_DIR.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from port_scanner.main import get_targets, scan_targets
from password_manager.main import generate_password, validate_password
from firewall_evasion_script.main import check_macos_firewall, check_ping, b_scan_targets
from windows_log_analyzer.main import run_analysis, plot_failed_logins
from packet_parser_simulator.main import run_simulation
from binder_image.main import analyze_jpeg_bytes

app = Flask(__name__)
app.secret_key = os.getenv("FLASK_SECRET_KEY") or os.urandom(24)
app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
    handlers=[
        logging.StreamHandler(),
        logging.FileHandler(BASE_DIR / "dashboard.log", encoding="utf-8"),
    ],
)

# =============================================================================
# BANCO DE DADOS (SQLite com queries parametrizadas contra SQL Injection)
# =============================================================================

def get_db() -> sqlite3.Connection:
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn

def init_db() -> None:
    with get_db() as conn:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                name TEXT NOT NULL,
                email TEXT NOT NULL UNIQUE,
                password_hash TEXT NOT NULL,
                created_at TEXT NOT NULL
            )
            """
        )


# =============================================================================
# SEGURANÇA: HEADERS + DECORATOR @login_required
# =============================================================================

@app.after_request
def set_security_headers(response):
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    return response


def login_required(view):
    """Bloqueia acesso às rotas protegidas se o usuário não estiver logado."""
    @wraps(view)
    def wrapped(*args, **kwargs):
        if "user_id" not in session:
            flash("Please log in to access the dashboard.", "warning")
            return redirect(url_for("login"))
        return view(*args, **kwargs)
    return wrapped


# =============================================================================
# ROTAS DE AUTENTICAÇÃO E DASHBOARD
# =============================================================================

@app.route("/")
def index():
    if "user_id" in session:
        return redirect(url_for("tools"))
    return redirect(url_for("login"))


@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        name = request.form.get("name", "").strip()
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")
        confirm_password = request.form.get("confirm_password", "")

        if not name or not email or len(password) < 8:
            flash("Fill all fields and use a password with at least 8 characters.", "danger")
            return render_template("register.html")

        if password != confirm_password:
            flash("Passwords do not match.", "danger")
            return render_template("register.html")

        password_hash = generate_password_hash(password)
        created_at = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

        try:
            with get_db() as conn:
                conn.execute(
                    "INSERT INTO users (name, email, password_hash, created_at) VALUES (?, ?, ?, ?)",
                    (name, email, password_hash, created_at),
                )
        except sqlite3.IntegrityError:
            flash("This e-mail is already registered. Try logging in.", "warning")
            return redirect(url_for("login"))

        flash("Account created successfully! Please log in.", "success")
        return redirect(url_for("login"))

    return render_template("register.html")


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")

        with get_db() as conn:
            user = conn.execute(
                "SELECT id, name, email, password_hash FROM users WHERE email = ?",
                (email,),
            ).fetchone()

        if user is None or not check_password_hash(user["password_hash"], password):
            flash("Invalid e-mail or password.", "danger")
            return render_template("login.html")

        session.clear()
        session["user_id"] = user["id"]
        session["user_name"] = user["name"]
        session["user_email"] = user["email"]
        flash(f"Welcome back, {user['name']}!", "success")
        return redirect(url_for("tools"))

    return render_template("login.html")


@app.route("/logout")
def logout():
    session.clear()
    flash("You have been logged out.", "info")
    return redirect(url_for("login"))


@app.route("/tools")
@login_required
def tools():
    return render_template("tools.html")

@app.route("/tools/port-scanner", methods=["GET", "POST"])
@login_required
def tool_port_scanner():
    results = None
    if request.method == "POST":
        ip = request.form.get("ip", "127.0.0.1").strip().lower()
        try:
            hosts = get_targets(ip)
            logging.info(f"[*] Ran get_targets function and got {hosts}")
            ports = range(1, 1025)
            results = scan_targets(hosts, ports)
            logging.info(f"[*] Scan targets return {results}")
        except ValueError:
            logging.warning(f"[*]User input invalid IP: {ip}")
            flash("Invalid IP or subnet.", "danger")
    return render_template("tool_port_scanner.html", results=results)


@app.route("/tools/password", methods=["GET", "POST"])
@login_required
def tool_password():
    password = ""
    length = 16
    result = None
    if request.method == "POST":
        action = request.form.get("action")  # "check" ou "generate"
        logging.info(f"[*] Action: {action}")
        length = int(request.form.get("length", 16))
        logging.info(f"[*] Length: {length}")
        if action == "generate":
            password = generate_password()
            logging.info(f"[*] Password generated: {password}")
        elif action == "check":
            if password is None:
                flash("No password typed!")
            password = str(request.form.get("password"))
            logging.info(f"[*] Password checked: {password}")
        else:
            flash("No valid action selected!")
            logging.critical(f"[*] No action valid selected")
        result = validate_password(password)
        logging.info(f"[*] Password validated: {password}")
        if not result["valid"] or not result["STRONG"]:
            logging.warning(f"Password: {password} not valid")
    return render_template("tool_password.html", password=password, length=length, result=result)


@app.route("/tools/firewall", methods=["GET", "POST"])
@login_required
def tool_firewall():
    host = "portquiz.net"
    ports_input = "21,22,23,25,53,80,110,143,443,445,587,3389,8080,8443"
    firewall_status = None
    icmp_allowed = None
    results = None
    if request.method == "POST":
        host = request.form.get("host", "portquiz.net").strip()
        ports_input = request.form.get("ports", ports_input).strip()
        firewall_status = check_macos_firewall()
        icmp_allowed = check_ping(host)
        int_ports_input = []
        num = ""
        logging.info(f"Analyzing: {host, ports_input, firewall_status, icmp_allowed}")
        for port in ports_input:
            if port.isnumeric():
                num+=port
            else:
                int_ports_input.append(int(num))
                num = ""
        results = b_scan_targets(host, int_ports_input)
        logging.info(f"Result: {results}")
    return render_template(
        "tool_firewall.html",
        host=host,
        ports_input=ports_input,
        firewall_status=firewall_status,
        icmp_allowed=icmp_allowed,
        results=results,
    )


@app.route("/tools/log-analyzer", methods=["GET", "POST"])
@login_required
def tool_log_analyzer():
    total_events = None
    alerts = None
    chart_url = None
    if request.method == "POST":
        df, alerts = run_analysis()
        total_events = len(df)
        chart_path = BASE_DIR / "static" / "failed_logins.png"
        plot_failed_logins(df, chart_path)
        chart_url = url_for("static", filename="failed_logins.png")
    return render_template(
        "tool_log_analyzer.html",
        total_events=total_events,
        alerts=alerts,
        chart_url=chart_url,
    )


@app.route("/tools/packet-ids", methods=["GET", "POST"])
@login_required
def tool_packet_ids():
    total_packets = None
    events = None
    if request.method == "POST":
        total_packets, events = run_simulation()
        logging.info(f"[*] Packet IDS simulation finished: {total_packets} packets, {len(events)} events")
    return render_template(
        "tool_packet_ids.html",
        total_packets=total_packets,
        events=events,
    )


@app.route("/tools/jpeg-detector", methods=["GET", "POST"])
@login_required
def tool_jpeg_detector():
    report = None
    if request.method == "POST":
        uploaded = request.files.get("image")
        if not uploaded or not uploaded.filename:
            flash("Please select a JPEG file to analyze.", "warning")
        else:
            data = uploaded.read()
            result = analyze_jpeg_bytes(data, filename=uploaded.filename)
            if not result["valid_jpeg"]:
                flash(result["error"], "danger")
                logging.warning(f"[*] JPEG detector rejected file: {result['error']}")
            else:
                report = result
                logging.info(
                    f"[*] JPEG analyzed: {report['filename']} | suspicious={report['is_suspicious']} | "
                    f"trailing={report['trailing_bytes']} | has_zip={report['has_zip']}"
                )
    return render_template("tool_jpeg_detector.html", report=report)


init_db()

if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5001, debug=False)
