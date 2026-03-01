import sqlite3

def init_db():
    conn = sqlite3.connect("threat_logs.db")
    cursor = conn.cursor()

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS logs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp TEXT,
            sender TEXT,
            subject TEXT,
            prediction TEXT,
            confidence REAL,
            threat_score INTEGER,
            risk TEXT
        )
    """)

    conn.commit()
    conn.close()


def save_log(timestamp, sender, subject, prediction, confidence, threat_score, risk):
    conn = sqlite3.connect("threat_logs.db")
    cursor = conn.cursor()

    cursor.execute("""
        INSERT INTO logs (timestamp, sender, subject, prediction, confidence, threat_score, risk)
        VALUES (?, ?, ?, ?, ?, ?, ?)
    """, (timestamp, sender, subject, prediction, confidence, threat_score, risk))

    conn.commit()
    conn.close()


def get_logs():
    conn = sqlite3.connect("threat_logs.db")
    cursor = conn.cursor()

    cursor.execute("SELECT * FROM logs ORDER BY id DESC")
    rows = cursor.fetchall()

    conn.close()
    return rows
