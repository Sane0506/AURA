
import sqlite3

def init_db():
    conn = sqlite3.connect('database.db')
    c = conn.cursor()
    c.execute("""
        CREATE TABLE IF NOT EXISTS scans (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            target TEXT NOT NULL,
            nmap_data TEXT,
            nikto_data TEXT,
            ai_analysis TEXT,
            status TEXT NOT NULL DEFAULT 'in_progress',
            timestamp DATETIME DEFAULT CURRENT_TIMESTAMP
        )
    """)
    conn.commit()
    conn.close()

def add_scan(target):
    conn = sqlite3.connect('database.db')
    c = conn.cursor()
    c.execute("INSERT INTO scans (target) VALUES (?)", (target,))
    scan_id = c.lastrowid
    conn.commit()
    conn.close()
    return scan_id

def update_scan(scan_id, nmap_data, nikto_data, ai_analysis):
    conn = sqlite3.connect('database.db')
    c = conn.cursor()
    c.execute("UPDATE scans SET nmap_data = ?, nikto_data = ?, ai_analysis = ?, status = 'completed' WHERE id = ?", (nmap_data, nikto_data, ai_analysis, scan_id))
    conn.commit()
    conn.close()

def get_scans():
    conn = sqlite3.connect('database.db')
    c = conn.cursor()
    c.execute("SELECT * FROM scans ORDER BY timestamp DESC")
    scans = c.fetchall()
    conn.close()
    return scans

def get_scan_by_id(scan_id):
    conn = sqlite3.connect('database.db')
    c = conn.cursor()
    c.execute("SELECT * FROM scans WHERE id = ?", (scan_id,))
    scan = c.fetchone()
    conn.close()
    return scan
