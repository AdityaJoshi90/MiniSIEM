from backend.database.db_manager import get_connection

VALID_STATUSES = {"OPEN", "INVESTIGATING", "RESOLVED"}


# 1. Retrieve all alerts with optional filters
def get_all_alerts(status=None, severity=None):

    query = "SELECT * FROM security_alerts WHERE 1=1"
    parameters = []

    if status:
        query += " AND status = ?"
        parameters.append(status.upper())

    if severity:
        query += " AND severity = ?"
        parameters.append(severity.upper())

    query += " ORDER BY created_at DESC"

    with get_connection() as connection:
        cursor = connection.cursor()
        cursor.execute(query, parameters)
        return cursor.fetchall()


# 2. Retrieve a specific alert using its ID
def get_alert_by_id(alert_id):

    with get_connection() as connection:
        cursor = connection.cursor()

        cursor.execute(
            "SELECT * FROM security_alerts WHERE alert_id = ?",
            (alert_id,)
        )

        return cursor.fetchone()


# 3. Update the status of an alert
def update_alert_status(alert_id, new_status):

    new_status = new_status.upper()

    if new_status not in VALID_STATUSES:
        print("Invalid status!")
        return False

    with get_connection() as connection:
        cursor = connection.cursor()

        cursor.execute(
            """
            UPDATE security_alerts
            SET status = ?
            WHERE alert_id = ?
            """,
            (new_status, alert_id)
        )

        if cursor.rowcount == 0:
            print("Alert not found.")
            return False

    print(f"Alert {alert_id} updated to {new_status}.")
    return True


# 4. Generate alert statistics
def get_alert_statistics():

    with get_connection() as connection:
        cursor = connection.cursor()

        cursor.execute(
            "SELECT COUNT(*) FROM security_alerts"
        )
        total_alerts = cursor.fetchone()[0]

        cursor.execute(
            """
            SELECT severity, COUNT(*)
            FROM security_alerts
            GROUP BY severity
            """
        )
        severity_stats = cursor.fetchall()

        cursor.execute(
            """
            SELECT status, COUNT(*)
            FROM security_alerts
            GROUP BY status
            """
        )
        status_stats = cursor.fetchall()

    return {
        "total_alerts": total_alerts,
        "severity": severity_stats,
        "status": status_stats
    }


# 5. Display alert management information
if __name__ == "__main__":

    print("\n========== MiniSIEM Alert Management ==========\n")

    alerts = get_all_alerts()

    print("ALL SECURITY ALERTS:\n")

    for alert in alerts:
        print("Alert ID:", alert[0])
        print("Rule ID:", alert[1])
        print("Alert:", alert[2])
        print("Source IP:", alert[3])
        print("Severity:", alert[5])
        print("Status:", alert[7])
        print("-" * 45)

    statistics = get_alert_statistics()

    print("\n========== ALERT STATISTICS ==========\n")
    print("Total Alerts:", statistics["total_alerts"])

    print("\nSeverity Breakdown:")
    for severity, count in statistics["severity"]:
        print(severity, ":", count)

    print("\nStatus Breakdown:")
    for status, count in statistics["status"]:
        print(status, ":", count)
        # Update alert investigation details
def update_alert_investigation(
    alert_id,
    assigned_to=None,
    investigation_notes=None,
    resolution_notes=None,
    new_status=None
):

    if new_status and new_status.upper() not in VALID_STATUSES:
        return False

    updates = []
    parameters = []

    if assigned_to is not None:
        updates.append("assigned_to = ?")
        parameters.append(assigned_to)

    if investigation_notes is not None:
        updates.append("investigation_notes = ?")
        parameters.append(investigation_notes)

    if resolution_notes is not None:
        updates.append("resolution_notes = ?")
        parameters.append(resolution_notes)

    if new_status is not None:
        updates.append("status = ?")
        parameters.append(new_status.upper())

    if not updates:
        return False

    parameters.append(alert_id)

    query = f"""
        UPDATE security_alerts
        SET {", ".join(updates)}
        WHERE alert_id = ?
    """

    with get_connection() as connection:
        cursor = connection.cursor()
        cursor.execute(query, parameters)

        return cursor.rowcount > 0