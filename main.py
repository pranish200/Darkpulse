from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from database.db import init_db, save_scan, save_breaches, save_pastes, save_cves, save_recon
from scanner.hibp import check_domain_breaches
from scanner.paste_scraper import scrape_pastes
from scanner.cve_tracker import get_cves
from scanner.risk_engine import calculate_risk
from scanner.telegram_monitor import search_telegram
from scanner.whois_lookup import get_whois
from scanner.dns_recon import get_dns_records
from scanner.ssl_checker import check_ssl
from report import generate_report
from fastapi.responses import FileResponse
from scheduler import start_scheduler
import os

app = FastAPI(title="DarkPulse API")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://localhost:3000"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

init_db()
start_scheduler()

@app.get("/")
def root():
    return {"message": "DarkPulse API is running"}

@app.post("/scan/{domain}")
def run_scan(domain: str):
    scan_id = save_scan(domain)

    breaches = check_domain_breaches(domain)
    save_breaches(scan_id, breaches)

    pastes = scrape_pastes(domain)
    save_pastes(scan_id, pastes)

    cves = get_cves(domain)
    save_cves(scan_id, cves)

    telegram_hits = search_telegram(domain)

    whois_data = get_whois(domain)
    dns_data = get_dns_records(domain)
    ssl_data = check_ssl(domain)
    save_recon(scan_id, whois_data, ssl_data, dns_data)

    risk = calculate_risk(breaches, pastes, cves, telegram_hits)

    return {
        "scan_id": scan_id,
        "domain": domain,
        "breaches_found": len(breaches),
        "pastes_found": len(pastes),
        "cves_found": len(cves),
        "telegram_hits": len(telegram_hits),
        "risk_score": risk["score"],
        "risk_level": risk["level"],
        "reasons": risk["reasons"],
        "whois": whois_data,
        "dns": dns_data,
        "ssl": ssl_data
    }

@app.get("/results/{scan_id}")
def get_results(scan_id: int):
    from database.db import get_connection
    conn = get_connection()
    cursor = conn.cursor()

    breaches = cursor.execute("SELECT * FROM breaches WHERE scan_id=?", (scan_id,)).fetchall()
    pastes = cursor.execute("SELECT * FROM pastes WHERE scan_id=?", (scan_id,)).fetchall()
    cves = cursor.execute("SELECT * FROM cves WHERE scan_id=?", (scan_id,)).fetchall()
    scan = cursor.execute("SELECT * FROM scans WHERE id=?", (scan_id,)).fetchone()
    recon = cursor.execute("SELECT * FROM recon WHERE scan_id=?", (scan_id,)).fetchone()

    conn.close()

    if not scan:
        return {"error": "Scan not found"}

    breaches_list = [dict(b) for b in breaches]
    pastes_list = [dict(p) for p in pastes]
    cves_list = [dict(c) for c in cves]
    recon_data = dict(recon) if recon else {}

    risk = calculate_risk(breaches_list, pastes_list, cves_list)

    return {
        "scan_id": scan_id,
        "domain": dict(scan)["domain"],
        "scanned_at": dict(scan)["scanned_at"],
        "breaches": breaches_list,
        "pastes": pastes_list,
        "cves": cves_list,
        "recon": recon_data,
        "risk_score": risk["score"],
        "risk_level": risk["level"],
        "reasons": risk["reasons"]
    }

@app.get("/scans")
def get_all_scans():
    from database.db import get_connection
    conn = get_connection()
    cursor = conn.cursor()
    scans = cursor.execute("SELECT * FROM scans ORDER BY scanned_at DESC").fetchall()
    conn.close()
    return {"scans": [dict(s) for s in scans]}

@app.delete("/scans/clear")
def clear_scans():
    from database.db import get_connection
    conn = get_connection()
    cursor = conn.cursor()
    cursor.execute("DELETE FROM scans")
    cursor.execute("DELETE FROM breaches")
    cursor.execute("DELETE FROM pastes")
    cursor.execute("DELETE FROM cves")
    cursor.execute("DELETE FROM recon")
    conn.commit()
    conn.close()
    return {"message": "All scan history cleared"}

@app.get("/report/{scan_id}")
def download_report(scan_id: int):
    from database.db import get_connection
    conn = get_connection()
    cursor = conn.cursor()

    scan = cursor.execute("SELECT * FROM scans WHERE id=?", (scan_id,)).fetchone()
    breaches = cursor.execute("SELECT * FROM breaches WHERE scan_id=?", (scan_id,)).fetchall()
    pastes = cursor.execute("SELECT * FROM pastes WHERE scan_id=?", (scan_id,)).fetchall()
    cves = cursor.execute("SELECT * FROM cves WHERE scan_id=?", (scan_id,)).fetchall()
    conn.close()

    breaches_list = [dict(b) for b in breaches]
    pastes_list = [dict(p) for p in pastes]
    cves_list = [dict(c) for c in cves]

    from scanner.risk_engine import calculate_risk
    risk = calculate_risk(breaches_list, pastes_list, cves_list)

    filename = generate_report(
        domain=dict(scan)["domain"],
        risk_score=risk["score"],
        risk_level=risk["level"],
        reasons=risk["reasons"],
        breaches=breaches_list,
        pastes=pastes_list,
        cves=cves_list
    )

    return FileResponse(filename, media_type="application/pdf", filename=filename)

@app.get("/test-alert")
def test_alert():
    from email_alert import send_alert
    send_alert(
        domain="test.com",
        risk_score=75,
        risk_level="HIGH",
        reasons=["Test alert from DarkPulse"],
        new_breaches=[{"name": "TestBreach", "breach_date": "2024-01-01", "pwn_count": 1000000}],
        new_cves=[]
    )
    return {"message": "Test alert sent"}

@app.get("/recon/{domain}")
def run_recon(domain: str):
    whois_data = get_whois(domain)
    dns_data = get_dns_records(domain)
    ssl_data = check_ssl(domain)

    return {
        "domain": domain,
        "whois": whois_data,
        "dns": dns_data,
        "ssl": ssl_data
    }