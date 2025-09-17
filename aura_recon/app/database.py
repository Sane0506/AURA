
import sqlite3

def init_db():
    conn = sqlite3.connect('database.db')
    c = conn.cursor()
    c.execute("""
        CREATE TABLE IF NOT EXISTS nmap_scans (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            target TEXT NOT NULL,
            scan_data TEXT NOT NULL,
            timestamp DATETIME DEFAULT CURRENT_TIMESTAMP
        )
    """)
    c.execute("""
        CREATE TABLE IF NOT EXISTS nikto_scans (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            target TEXT NOT NULL,
            scan_data TEXT NOT NULL,
            timestamp DATETIME DEFAULT CURRENT_TIMESTAMP
        )
    """)
    conn.commit()
    conn.close()

def add_nmap_scan(target, scan_data):
    conn = sqlite3.connect('database.db')
    c = conn.cursor()
    c.execute("INSERT INTO nmap_scans (target, scan_data) VALUES (?, ?)", (target, scan_data))
    conn.commit()
    conn.close()

def add_nikto_scan(target, scan_data):
    conn = sqlite3.connect('database.db')
    c = conn.cursor()
    c.execute("INSERT INTO nikto_scans (target, scan_data) VALUES (?, ?)", (target, scan_data))
    conn.commit()
    conn.close()

def get_nmap_scans():
    conn = sqlite3.connect('database.db')
    c = conn.cursor()
    c.execute("SELECT * FROM nmap_scans ORDER BY timestamp DESC")
    scans = c.fetchall()
    conn.close()
    return scans

def get_nikto_scans():
    conn = sqlite3.connect('database.db')
    c = conn.cursor()
    c.execute("SELECT * FROM nikto_scans ORDER BY timestamp DESC")
    scans = c.fetchall()
    conn.close()
    return scans

def get_nmap_scan_by_id(scan_id):
    conn = sqlite3.connect('database.db')
    c = conn.cursor()
    c.execute("SELECT * FROM nmap_scans WHERE id = ?", (scan_id,))
    scan = c.fetchone()
    conn.close()
    return scan

def get_nikto_scan_by_id(scan_id):
    conn = sqlite3.connect('database.db')
    c = conn.cursor()
    c.execute("SELECT * FROM nikto_scans WHERE id = ?", (scan_id,))
    scan = c.fetchone()
    conn.close()
    return scan
