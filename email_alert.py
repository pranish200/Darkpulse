import smtplib
from email.mime.text import MIMEText
from email.mime.multipart import MIMEMultipart
import os
from dotenv import load_dotenv

load_dotenv()

SENDER_EMAIL = os.getenv("ALERT_EMAIL")
SENDER_PASSWORD = os.getenv("ALERT_PASSWORD")
RECEIVER_EMAIL = os.getenv("RECEIVER_EMAIL")

def send_alert(domain, risk_score, risk_level, reasons, new_breaches, new_cves):
    print(f"Sender: {SENDER_EMAIL}")
    print(f"Receiver: {RECEIVER_EMAIL}")
    print(f"Password loaded: {'YES' if SENDER_PASSWORD else 'NO'}")

    try:
        msg = MIMEMultipart("alternative")
        msg["Subject"] = f"DarkPulse Alert — {domain} | Risk: {risk_level}"
        msg["From"] = SENDER_EMAIL
        msg["To"] = RECEIVER_EMAIL

        html = f"""
        <html>
        <body style="background:#0a0a0f;color:#fff;font-family:monospace;padding:30px;">
            <h1 style="color:#dc2626;">DARKPULSE THREAT ALERT</h1>
            <hr style="border-color:#333;">
            <p style="color:#aaa;">A scheduled rescan has detected new threats for:</p>
            <h2 style="color:#fff;">Target: {domain}</h2>
            <h3 style="color:#dc2626;">Risk Score: {risk_score}/100 — {risk_level}</h3>
            <h3 style="color:#f87171;">Threat Reasons:</h3>
            <ul>
                {"".join(f'<li style="color:#ccc;">{r}</li>' for r in reasons)}
            </ul>
            {"<h3 style='color:#f87171;'>New Breaches Found:</h3><ul>" + "".join(f'<li style="color:#ccc;">{b["name"]} — {b["breach_date"]} — {str(b["pwn_count"])} records</li>' for b in new_breaches) + "</ul>" if new_breaches else ""}
            {"<h3 style='color:#60a5fa;'>New CVEs Found:</h3><ul>" + "".join(f'<li style="color:#ccc;">{c["cve_id"]} — Severity: {c["severity"]}</li>' for c in new_cves) + "</ul>" if new_cves else ""}
            <hr style="border-color:#333;margin-top:30px;">
            <p style="color:#555;font-size:11px;">DARKPULSE // AUTOMATED THREAT INTELLIGENCE // FOR ETHICAL USE ONLY</p>
        </body>
        </html>
        """

        msg.attach(MIMEText(html, "html"))

        print("Connecting to Gmail SMTP...")
        with smtplib.SMTP_SSL("smtp.gmail.com", 465) as server:
            print("Logging in...")
            server.login(SENDER_EMAIL, SENDER_PASSWORD)
            print("Sending email...")
            server.sendmail(SENDER_EMAIL, RECEIVER_EMAIL, msg.as_string())
            print("Email sent successfully!")

        return True

    except Exception as e:
        print(f"Email alert error: {e}")
        return False