from backend.parser.log_parser import parse_log_file

from backend.detectors.threat_detector import detect_threats

from backend.database.db_manager import (
    initialize_database,
    save_events,
    save_alerts
)


if __name__ == "__main__":

    log_file = "sample_logs/auth.log"

    # Initialize database
    initialize_database()

    # Parse authentication logs
    events = parse_log_file(log_file)

    # Store authentication events
    save_events(events)

    # Detect suspicious activities
    alerts = detect_threats(events)

    # Store generated alerts
    save_alerts(alerts)

    print("\n========== MiniSIEM Threat Detection ==========\n")

    if alerts:

        for alert in alerts:

            print("Rule ID:", alert["rule_id"])
            print("Alert:", alert["alert_type"])
            print("Source IP:", alert["source_ip"])
            print("Severity:", alert["severity"])
            print("Description:", alert["description"])

            print("-" * 50)

    else:

        print("No suspicious activities detected.")

    print("\nTotal events processed:", len(events))
    print("Total alerts generated:", len(alerts))