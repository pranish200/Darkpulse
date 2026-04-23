import sqlite3
import os

DB_PATH = os.path.join(os.path.dirname(__file__), "darkpulse.db")

def get_connection():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn

def init_db():
    conn = get_connection()
    cursor = conn.cursor()

    cursor.executescript("""
        CREATE TABLE IF NOT EXISTS scans (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            domain TEXT NOT NULL,
            scanned_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        );

        CREATE TABLE IF NOT EXISTS breaches (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            scan_id INTEGER,
            source TEXT,
            name TEXT,
            breach_date TEXT,
            description TEXT,
            severity TEXT,
            pwn_count INTEGER,
            FOREIGN KEY (scan_id) REFERENCES scans(id)
        );

        CREATE TABLE IF NOT EXISTS pastes (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            scan_id INTEGER,
            url TEXT,
            source TEXT,
            FOREIGN KEY (scan_id) REFERENCES scans(id)
        );

        CREATE TABLE IF NOT EXISTS cves (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            scan_id INTEGER,
            cve_id TEXT,
            description TEXT,
            score REAL,
            severity TEXT,
            FOREIGN KEY (scan_id) REFERENCES scans(id)
        );

        CREATE TABLE IF NOT EXISTS recon (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            scan_id INTEGER,
            whois_registrar TEXT,
            whois_creation TEXT,
            whois_expiration TEXT,
            whois_country TEXT,
            ssl_valid INTEGER,
            ssl_issued_to TEXT,
            ssl_issued_by TEXT,
            ssl_expiry TEXT,
            ssl_days_left INTEGER,
            ssl_status TEXT,
            dns_a TEXT,
            dns_mx TEXT,
            dns_txt TEXT,
            dns_ns TEXT,
            FOREIGN KEY (scan_id) REFERENCES scans(id)
        );
    """)

    conn.commit()
    conn.close()
    print("Database initialized successfully.")

def save_scan(domain: str):
    conn = get_connection()
    cursor = conn.cursor()
    cursor.execute("INSERT INTO scans (domain) VALUES (?)", (domain,))
    conn.commit()
    scan_id = cursor.lastrowid
    conn.close()
    return scan_id

def save_breaches(scan_id: int, breaches: list):
    conn = get_connection()
    cursor = conn.cursor()
    for b in breaches:
        cursor.execute("""
            INSERT INTO breaches (scan_id, source, name, breach_date, description, pwn_count)
            VALUES (?, ?, ?, ?, ?, ?)
        """, (scan_id, "HIBP", b["name"], b["breach_date"], b["description"], b["pwn_count"]))
    conn.commit()
    conn.close()

def save_pastes(scan_id: int, pastes: list):
    conn = get_connection()
    cursor = conn.cursor()
    for p in pastes:
        cursor.execute("""
            INSERT INTO pastes (scan_id, url, source)
            VALUES (?, ?, ?)
        """, (scan_id, p["url"], p["source"]))
    conn.commit()
    conn.close()

def save_cves(scan_id: int, cves: list):
    conn = get_connection()
    cursor = conn.cursor()
    for c in cves:
        cursor.execute("""
            INSERT INTO cves (scan_id, cve_id, description, score, severity)
            VALUES (?, ?, ?, ?, ?)
        """, (scan_id, c["cve_id"], c["description"], c["score"], c["severity"]))
    conn.commit()
    conn.close()

def save_recon(scan_id: int, whois_data: dict, ssl_data: dict, dns_data: dict):
    conn = get_connection()
    cursor = conn.cursor()
    cursor.execute("""
        INSERT INTO recon (
            scan_id, whois_registrar, whois_creation, whois_expiration, whois_country,
            ssl_valid, ssl_issued_to, ssl_issued_by, ssl_expiry, ssl_days_left, ssl_status,
            dns_a, dns_mx, dns_txt, dns_ns
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    """, (
        scan_id,
        whois_data.get("registrar"), whois_data.get("creation_date"),
        whois_data.get("expiration_date"), whois_data.get("country"),
        ssl_data.get("valid"), ssl_data.get("issued_to"), ssl_data.get("issued_by"),
        ssl_data.get("expiry_date"), ssl_data.get("days_left"), ssl_data.get("status"),
        str(dns_data.get("A", [])), str(dns_data.get("MX", [])),
        str(dns_data.get("TXT", [])), str(dns_data.get("NS", []))
    ))
    conn.commit()
    conn.close()

if __name__ == "__main__":
    init_db()