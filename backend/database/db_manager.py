import sqlite3
from pathlib import Path


# Define database location
BASE_DIR = Path(__file__).resolve().parents[2]

DB_PATH = BASE_DIR / "minisiem.db"


# Establish database connection
def get_connection():

    return sqlite3.connect(DB_PATH)


# Create database tables
def initialize_database():

    with get_connection() as connection:

        cursor = connection.cursor()

        # Security Events Table
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS security_events (

                event_id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT NOT NULL,
                event_type TEXT NOT NULL,
                username TEXT NOT NULL,
                source_ip TEXT NOT NULL

            )
        """)
                # Add investigation columns if they do not already exist
        cursor.execute("PRAGMA table_info(security_alerts)")
        existing_columns = [
            column[1] for column in cursor.fetchall()
        ]

        if "assigned_to" not in existing_columns:
            cursor.execute("""
                ALTER TABLE security_alerts
                ADD COLUMN assigned_to TEXT
            """)

        if "investigation_notes" not in existing_columns:
            cursor.execute("""
                ALTER TABLE security_alerts
                ADD COLUMN investigation_notes TEXT
            """)

        if "resolution_notes" not in existing_columns:
            cursor.execute("""
                ALTER TABLE security_alerts
                ADD COLUMN resolution_notes TEXT
            """)

        # Security Alerts Table
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS security_alerts (

                alert_id INTEGER PRIMARY KEY AUTOINCREMENT,
                rule_id TEXT NOT NULL,
                alert_type TEXT NOT NULL,
                source_ip TEXT NOT NULL,
                attempts INTEGER,
                severity TEXT NOT NULL,
                description TEXT NOT NULL,
                status TEXT DEFAULT 'OPEN',
                created_at DATETIME DEFAULT CURRENT_TIMESTAMP

            )
        """)

        connection.commit()

    print("Database initialized successfully.")


# Store authentication events
def save_events(events):

    with get_connection() as connection:

        cursor = connection.cursor()

        cursor.executemany("""
            INSERT INTO security_events
            (timestamp, event_type, username, source_ip)
            VALUES (?, ?, ?, ?)
        """, [
            (
                event["timestamp"],
                event["event_type"],
                event["username"],
                event["source_ip"]
            )
            for event in events
        ])

    print(f"{len(events)} security events stored.")


# Store generated alerts
def save_alerts(alerts):

    with get_connection() as connection:

        cursor = connection.cursor()

        cursor.executemany("""
            INSERT INTO security_alerts
            (rule_id, alert_type, source_ip, attempts,
             severity, description)
            VALUES (?, ?, ?, ?, ?, ?)
        """, [
            (
                alert["rule_id"],
                alert["alert_type"],
                alert["source_ip"],
                alert.get("attempts", 0),
                alert["severity"],
                alert["description"]
            )
            for alert in alerts
        ])

    print(f"{len(alerts)} security alerts stored.")


# Retrieve all security events
def get_events():

    with get_connection() as connection:

        cursor = connection.cursor()

        cursor.execute("SELECT * FROM security_events")

        return cursor.fetchall()


# Retrieve all security alerts
def get_alerts():

    with get_connection() as connection:

        cursor = connection.cursor()

        cursor.execute("SELECT * FROM security_alerts")

        return cursor.fetchall()
    
def alert_exists_recently(alert):

    with get_connection() as connection:
        cursor = connection.cursor()

        cursor.execute(
            """
            SELECT 1
            FROM security_alerts
            WHERE rule_id = ?
            AND source_ip = ?
            AND alert_type = ?
            AND created_at >= datetime('now', '-10 minutes')
            LIMIT 1
            """,
            (
                alert["rule_id"],
                alert["source_ip"],
                alert["alert_type"]
            )
        )

        return cursor.fetchone() is not None