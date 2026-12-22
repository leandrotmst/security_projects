import os
import smtplib
from email.message import EmailMessage
from dotenv import load_dotenv
from pathlib import Path
import ssl


BASE_DIR = Path(__file__).resolve().parent

import sys
ROOT_DIR = BASE_DIR.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))
from windows_log_analyzer.main import run_analysis

load_dotenv(ROOT_DIR / ".env")

def send_email(subject: str, sender: str, receiver: str, app_password: str, content: str):
    msg = EmailMessage()
    msg["Subject"] = subject
    msg["From"] = sender
    msg["To"] = receiver
    msg.set_content(content)

    try:
        context = ssl.create_default_context()
        with smtplib.SMTP_SSL("smtp.gmail.com", 465, context=context) as server:
            server.login(sender, app_password)
            server.send_message(msg=msg)
        print("Email sent successfully!")
    except Exception as e:
        print(f"Error sending email: {e}")

def main():
    _, alerts = run_analysis()

    sender_email = str(os.getenv("SENDER_EMAIL")).strip()
    if not sender_email:
        raise RuntimeError("SENDER_EMAIL is not set. Check your .env file.")
    app_password = str(os.getenv("APP_PASSWORD")).strip()
    if not app_password:
        raise RuntimeError("APP_PASSWORD is not set. Check your .env file.")
    receiver_email = str(os.getenv("RECEIVER_EMAIL")).strip()
    if not receiver_email:
        raise RuntimeError("RECEIVER_EMAIL is not set. Check your .env file.")

    critical_logs = []
    warning_logs = []

    for alert in alerts:
        if alert["severity"] == "CRITICAL":
            critical_logs.append(alert)
        elif alert["severity"] == "WARNING":
            warning_logs.append(alert)
        else:
            print("Just info log")

    critical_text = "\n".join(f"- [{a['rule']}] {a['details']}" for a in critical_logs) or "None"
    warning_text = "\n".join(f"- [{a['rule']}] {a['details']}" for a in warning_logs) or "None"
        
    content = (
        f"Security Alert Summary ({len(critical_logs)} CRITICAL, {len(warning_logs)} WARNING)\n\n"
        f"=== CRITICAL ===\n{critical_text}\n\n"
        f"=== WARNING ===\n{warning_text}\n"
    )
    send_email("Logs", sender_email, receiver_email, app_password, content)

if __name__ == '__main__':
    main()