
import sqlite3
import json
from datetime import datetime

DATABASE = "phishguard.db"


def get_connection():
    return sqlite3.connect(DATABASE)


def initialize_database():
    with get_connection() as connection:
        connection.execute("""
            CREATE TABLE IF NOT EXISTS scan_history (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                scanned_url TEXT NOT NULL,
                risk_score INTEGER NOT NULL,
                heuristic_status TEXT NOT NULL,
                overall_status TEXT NOT NULL,
                threat_sources TEXT,
                scan_time TEXT NOT NULL
            )
        """)


def save_scan(url, score, heuristic_status,
              overall_status, threat_sources):

    scan_time = datetime.now().strftime(
        "%Y-%m-%d %H:%M:%S"
    )

    with get_connection() as connection:
        connection.execute("""
            INSERT INTO scan_history (
                scanned_url,
                risk_score,
                heuristic_status,
                overall_status,
                threat_sources,
                scan_time
            )
            VALUES (?, ?, ?, ?, ?, ?)
        """, (
            url,
            score,
            heuristic_status,
            overall_status,
            json.dumps(threat_sources),
            scan_time
        ))


def get_scan_history():
    with get_connection() as connection:
        cursor = connection.execute("""
            SELECT
                id,
                scanned_url,
                risk_score,
                heuristic_status,
                overall_status,
                threat_sources,
                scan_time
            FROM scan_history
            ORDER BY id DESC
        """)

        return cursor.fetchall()