from backend.database.db_manager import (
    initialize_database,
    save_events,
    save_alerts,
    get_connection
)


def test_database_initialization():
    initialize_database()
    print("Database Initialization: PASSED")


def test_save_and_retrieve_event():

    test_event = {
        "timestamp": "2026-12-29 12:00:00",
        "event_type": "FAILED_LOGIN",
        "username": "database_test_user",
        "source_ip": "192.168.1.250"
    }

    save_events([test_event])

    with get_connection() as connection:
        cursor = connection.cursor()

        cursor.execute("""
            SELECT * FROM security_events
            WHERE username = ?
            AND source_ip = ?
            AND timestamp = ?
        """, (
            test_event["username"],
            test_event["source_ip"],
            test_event["timestamp"]
        ))

        result = cursor.fetchone()

    assert result is not None
    print("Security Event Storage: PASSED")


def test_save_and_retrieve_alert():

    test_alert = {
        "rule_id": "TEST_DB",
        "alert_type": "Database Testing Alert",
        "source_ip": "192.168.1.250",
        "attempts": 3,
        "severity": "HIGH",
        "description": "Test alert for database verification"
    }

    save_alerts([test_alert])

    with get_connection() as connection:
        cursor = connection.cursor()

        cursor.execute("""
            SELECT * FROM security_alerts
            WHERE rule_id = ?
            AND source_ip = ?
            AND alert_type = ?
        """, (
            test_alert["rule_id"],
            test_alert["source_ip"],
            test_alert["alert_type"]
        ))

        result = cursor.fetchone()

    assert result is not None
    print("Security Alert Storage: PASSED")


if __name__ == "__main__":

    test_database_initialization()
    test_save_and_retrieve_event()
    test_save_and_retrieve_alert()

    print("\nAll database tests completed!")