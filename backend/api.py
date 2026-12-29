from backend.collectors.log_collector import (
    start_monitoring,
    stop_monitoring_process,
    monitoring_status
)
from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware

from backend.database.db_manager import (
    get_connection,
    initialize_database
)
from backend.alerts.alert_manager import (
    update_alert_investigation
)

app = FastAPI(
    title="MiniSIEM API",
    description="Security Monitoring and Threat Detection Platform",
    version="1.0"
)

# Allow communication with the frontend
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=False,
    allow_methods=["*"],
    allow_headers=["*"]
)


# Convert database rows into JSON-friendly dictionaries
def fetch_data(query, parameters=()):

    with get_connection() as connection:
        connection.row_factory = None
        cursor = connection.cursor()
        cursor.execute(query, parameters)

        columns = [column[0] for column in cursor.description]

        return [
            dict(zip(columns, row))
            for row in cursor.fetchall()
        ]


# 1. Check backend health
@app.get("/api/health")
def health_check():

    return {
        "status": "running",
        "message": "MiniSIEM backend is working!"
    }


# 2. Retrieve all security events
@app.get("/api/events")
def get_security_events():

    return fetch_data("""
        SELECT * FROM security_events
        ORDER BY event_id DESC
    """)


# 3. Retrieve all security alerts
@app.get("/api/alerts")
def get_security_alerts(
    severity: str = None,
    status: str = None
):

    query = "SELECT * FROM security_alerts WHERE 1=1"
    parameters = []

    if severity:
        query += " AND severity = ?"
        parameters.append(severity.upper())

    if status:
        query += " AND status = ?"
        parameters.append(status.upper())

    query += " ORDER BY alert_id DESC"

    return fetch_data(query, tuple(parameters))


# 4. Retrieve dashboard statistics
@app.get("/api/stats")
def get_dashboard_statistics():

    with get_connection() as connection:
        cursor = connection.cursor()

        cursor.execute(
            "SELECT COUNT(*) FROM security_events"
        )
        total_events = cursor.fetchone()[0]

        cursor.execute(
            "SELECT COUNT(*) FROM security_alerts"
        )
        total_alerts = cursor.fetchone()[0]

        cursor.execute("""
            SELECT severity, COUNT(*)
            FROM security_alerts
            GROUP BY severity
        """)
        severity_data = cursor.fetchall()

        cursor.execute("""
            SELECT status, COUNT(*)
            FROM security_alerts
            GROUP BY status
        """)
        status_data = cursor.fetchall()

    return {
        "total_events": total_events,
        "total_alerts": total_alerts,
        "severity_breakdown": {
            severity: count
            for severity, count in severity_data
        },
        "status_breakdown": {
            status: count
            for status, count in status_data
        }
    }


# 5. Update alert status through the API
@app.put("/api/alerts/{alert_id}/status")
def update_alert_status(alert_id: int, new_status: str):

    new_status = new_status.upper()

    if new_status not in {"OPEN", "INVESTIGATING", "RESOLVED"}:
        raise HTTPException(
            status_code=400,
            detail="Invalid alert status."
        )

    with get_connection() as connection:
        cursor = connection.cursor()

        cursor.execute("""
            UPDATE security_alerts
            SET status = ?
            WHERE alert_id = ?
        """, (new_status, alert_id))

        if cursor.rowcount == 0:
            raise HTTPException(
                status_code=404,
                detail="Alert not found."
            )

    return {
        "message": "Alert status updated successfully.",
        "alert_id": alert_id,
        "new_status": new_status
    }
# 6. Update alert investigation details
@app.put("/api/alerts/{alert_id}/investigation")
def update_investigation(
    alert_id: int,
    assigned_to: str = None,
    investigation_notes: str = None,
    resolution_notes: str = None,
    new_status: str = None
):

    updated = update_alert_investigation(
        alert_id=alert_id,
        assigned_to=assigned_to,
        investigation_notes=investigation_notes,
        resolution_notes=resolution_notes,
        new_status=new_status
    )

    if not updated:
        raise HTTPException(
            status_code=400,
            detail="Unable to update investigation. Check alert ID and supplied details."
        )

    return {
        "message": "Alert investigation updated successfully.",
        "alert_id": alert_id
    }


# Initialize database when the API starts
@app.on_event("startup")
def startup_event():
    initialize_database()
    # Start real-time monitoring
@app.post("/api/monitor/start")
def start_log_monitoring():

    started = start_monitoring()

    if not started:
        return {
            "message": "Monitoring is already running.",
            "status": "running"
        }

    return {
        "message": "Real-time monitoring started.",
        "status": "running"
    }


# Stop real-time monitoring
@app.post("/api/monitor/stop")
def stop_log_monitoring():

    stopped = stop_monitoring_process()

    if not stopped:
        return {
            "message": "Monitoring is not running.",
            "status": "stopped"
        }

    return {
        "message": "Real-time monitoring stopped.",
        "status": "stopped"
    }


# Check monitoring status
@app.get("/api/monitor/status")
def get_monitoring_status():

    return {
        "monitoring": monitoring_status()
    }