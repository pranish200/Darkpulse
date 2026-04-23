import schedule
import time
import threading
from database.db import get_connection
from scanner.hibp import check_domain_breaches
from scanner.cve_tracker import get_cves
from scanner.paste_scraper import scrape_pastes
from scanner.risk_engine import calculate_risk
from email_alert import send_alert

def get_all_domains():
    conn = get_connection()
    cursor = conn.cursor()
    rows = cursor.execute("SELECT DISTINCT domain FROM scans").fetchall()
    conn.close()
    return [row["domain"] for row in rows]

def get_previous_breach_names(domain):
    conn = get_connection()
    cursor = conn.cursor()
    rows = cursor.execute("""
        SELECT DISTINCT b.name FROM breaches b
        JOIN scans s ON b.scan_id = s.id
        WHERE s.domain = ?
    """, (domain,)).fetchall()
    conn.close()
    return [row["name"] for row in rows]

def get_previous_cve_ids(domain):
    conn = get_connection()
    cursor = conn.cursor()
    rows = cursor.execute("""
        SELECT DISTINCT c.cve_id FROM cves c
        JOIN scans s ON c.scan_id = s.id
        WHERE s.domain = ?
    """, (domain,)).fetchall()
    conn.close()
    return [row["cve_id"] for row in rows]

def rescan_domain(domain):
    print(f"[Scheduler] Rescanning {domain}...")

    previous_breaches = get_previous_breach_names(domain)
    previous_cves = get_previous_cve_ids(domain)

    breaches = check_domain_breaches(domain)
    pastes = scrape_pastes(domain)
    cves = get_cves(domain)

    new_breaches = [b for b in breaches if b["name"] not in previous_breaches]
    new_cves = [c for c in cves if c["cve_id"] not in previous_cves]

    if new_breaches or new_cves:
        print(f"[Scheduler] New threats found for {domain} — sending alert")
        risk = calculate_risk(breaches, pastes, cves)
        send_alert(
            domain=domain,
            risk_score=risk["score"],
            risk_level=risk["level"],
            reasons=risk["reasons"],
            new_breaches=new_breaches,
            new_cves=new_cves
        )
    else:
        print(f"[Scheduler] No new threats for {domain}")

def run_scheduler():
    print("[Scheduler] Started — rescanning every 24 hours")
    schedule.every(24).hours.do(lambda: [rescan_domain(d) for d in get_all_domains()])
    while True:
        schedule.run_pending()
        time.sleep(60)

def start_scheduler():
    thread = threading.Thread(target=run_scheduler, daemon=True)
    thread.start()