import sqlite3
import os
import json
import logging
from datetime import datetime

logger = logging.getLogger("SentinelDB")

DB_PATH = os.path.join(os.path.dirname(__file__), "sentinel.db")

def get_db_connection():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn

def init_db():
    """
    Initializes database tables for Scan History, Digital DNA, and Threat Intelligence feeds.
    """
    logger.info(f"Initializing SQLite database at: {DB_PATH}")
    conn = get_db_connection()
    cursor = conn.cursor()
    
    # 1. Scan History Table
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS scan_history (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            url TEXT NOT NULL,
            domain TEXT NOT NULL,
            trust_score INTEGER NOT NULL,
            risk_level TEXT NOT NULL,
            category_scores TEXT NOT NULL, -- JSON string of breakdowns
            timestamp DATETIME DEFAULT CURRENT_TIMESTAMP
        )
    """)
    
    # 2. Digital DNA Table (checks for layout/form changes over time)
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS digital_dna (
            domain TEXT PRIMARY KEY,
            dna_hash TEXT NOT NULL,
            last_updated DATETIME DEFAULT CURRENT_TIMESTAMP
        )
    """)
    
    # 3. Threat Intelligence Blocklist (IOCs)
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS threat_intel (
            indicator TEXT PRIMARY KEY, -- domain name or IP
            type TEXT NOT NULL,         -- 'domain' or 'ip'
            threat_type TEXT NOT NULL,  -- 'phishing', 'malware', 'scam'
            source TEXT NOT NULL,
            added_on DATETIME DEFAULT CURRENT_TIMESTAMP
        )
    """)
    
    conn.commit()
    
    # Seed initial mock threat intelligence data if empty
    cursor.execute("SELECT COUNT(*) FROM threat_intel")
    if cursor.fetchone()[0] == 0:
        seed_threats = [
            ("paypal-security-login-update.tk", "domain", "phishing", "OpenPhish"),
            ("chase-bank-verify-account.net", "domain", "phishing", "PhishTank"),
            ("netflix-billing-fraud.cc", "domain", "scam", "AbuseCH"),
            ("198.51.100.42", "ip", "malware", "FeodoTracker"),
            ("203.0.113.111", "ip", "scam", "ThreatCrowd")
        ]
        cursor.executemany("""
            INSERT OR IGNORE INTO threat_intel (indicator, type, threat_type, source)
            VALUES (?, ?, ?, ?)
        """, seed_threats)
        conn.commit()
        logger.info("Database seeded with default Threat Intelligence IOCs.")
        
    conn.close()

def save_scan(url: str, domain: str, score: int, risk_level: str, category_scores: dict):
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute("""
        INSERT INTO scan_history (url, domain, trust_score, risk_level, category_scores)
        VALUES (?, ?, ?, ?, ?)
    """, (url, domain, score, risk_level, json.dumps(category_scores)))
    conn.commit()
    conn.close()

def get_scan_history(limit: int = 15):
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute("""
        SELECT url, domain, trust_score, risk_level, category_scores, timestamp 
        FROM scan_history 
        ORDER BY timestamp DESC 
        LIMIT ?
    """, (limit,))
    rows = cursor.fetchall()
    conn.close()
    
    history = []
    for row in rows:
        history.append({
            "url": row["url"],
            "domain": row["domain"],
            "trust_score": row["trust_score"],
            "risk_level": row["risk_level"],
            "category_scores": json.loads(row["category_scores"]),
            "timestamp": row["timestamp"]
        })
    return history

def check_digital_dna(domain: str, new_hash: str) -> dict:
    """
    Compares the newly generated DNA hash of a website with the historical database.
    Returns a status dict:
      - 'match': True if matches or is a brand new entry.
      - 'previous_hash': Stored hash if mismatched.
    """
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute("SELECT dna_hash FROM digital_dna WHERE domain = ?", (domain,))
    row = cursor.fetchone()
    
    result = {"match": True, "details": "Matches stored layout fingerprint."}
    
    if row:
        stored_hash = row["dna_hash"]
        if stored_hash != new_hash:
            result = {
                "match": False,
                "details": "Website structure changed significantly from previous visit (potential hijack or layout cloning)."
            }
            # Update the stored DNA to the latest state
            cursor.execute("""
                UPDATE digital_dna 
                SET dna_hash = ?, last_updated = CURRENT_TIMESTAMP 
                WHERE domain = ?
            """, (new_hash, domain))
            conn.commit()
    else:
        # First time visiting, register DNA fingerprint
        cursor.execute("""
            INSERT INTO digital_dna (domain, dna_hash)
            VALUES (?, ?)
        """, (domain, new_hash))
        conn.commit()
        result = {"match": True, "details": "New website registered in Digital DNA registry."}
        
    conn.close()
    return result

def query_threat_intel(indicator: str) -> dict:
    """
    Checks if a domain name or IP is cataloged as an Indicator of Compromise (IOC).
    """
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute("""
        SELECT threat_type, source, added_on 
        FROM threat_intel 
        WHERE indicator = ?
    """, (indicator.lower().strip(),))
    row = cursor.fetchone()
    conn.close()
    
    if row:
        return {
            "flagged": True,
            "threat_type": row["threat_type"],
            "source": row["source"],
            "added_on": row["added_on"]
        }
    return {"flagged": False}

# Initialize database on module import
init_db()
