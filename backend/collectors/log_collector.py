import time
import threading
from pathlib import Path
from datetime import datetime, timedelta

from backend.parser.log_parser import parse_log_line
from backend.detectors.threat_detector import detect_threats
from backend.database.db_manager import (
    save_events,
    save_alerts,
    alert_exists_recently
)


BASE_DIR = Path(__file__).resolve().parents[2]

LOG_FILE = BASE_DIR / "sample_logs" / "live_auth.log"

monitor_thread = None
stop_monitoring = threading.Event()

monitor_events = []


# Remove events older than 10 minutes
def cleanup_old_events(events, current_time):

    events[:] = [
        event
        for event in events
        if timedelta(0) <= (
            current_time - datetime.strptime(
                event["timestamp"],
                "%Y-%m-%d %H:%M:%S"
            )
        ) <= timedelta(minutes=10)
    ]

    return events


# Real-time log monitoring
def monitor_log_file():

    print("Real-time log monitoring started.")

    # Start reading only newly added log entries.
    if LOG_FILE.exists():
        file_position = LOG_FILE.stat().st_size
    else:
        file_position = 0

    pending_data = ""

    try:

        while not stop_monitoring.is_set():

            if not LOG_FILE.exists():
                time.sleep(1)
                continue

            # Read newly added log entries.
            with open(LOG_FILE, "r", encoding="utf-8") as file:

                file.seek(file_position)

                new_data = file.read()

                file_position = file.tell()

            pending_data += new_data

            lines = pending_data.split("\n")

            # Preserve incomplete lines.
            pending_data = lines.pop()

            for line in lines:

                event = parse_log_line(line.strip())

                if not event:
                    continue

                print("\nNew security event detected:")
                print(event)

                # Add event to monitoring memory.
                monitor_events.append(event)

                # Save event in database.
                save_events([event])

                # Get event timestamp.
                current_time = datetime.strptime(
                    event["timestamp"],
                    "%Y-%m-%d %H:%M:%S"
                )

                # Remove events outside the 10-minute window.
                cleanup_old_events(
                    monitor_events,
                    current_time
                )

                # Detect threats using recent events.
                alerts = detect_threats(monitor_events)

                # Process generated alerts.
                for alert in alerts:

                    if not alert_exists_recently(alert):

                        save_alerts([alert])

                        print("\nTHREAT DETECTED!")
                        print("Rule:", alert["rule_id"])
                        print("Alert:", alert["alert_type"])
                        print("Severity:", alert["severity"])

                    else:

                        print(
                            "Duplicate alert ignored:",
                            alert["rule_id"],
                            alert["source_ip"]
                        )

            time.sleep(1)

    except Exception as error:

        print("Monitoring error:", error)

    print("Log monitoring stopped.")


# Start monitoring
def start_monitoring():

    global monitor_thread

    if monitor_thread and monitor_thread.is_alive():
        return False

    stop_monitoring.clear()

    # Clear events from previous monitoring session.
    monitor_events.clear()

    monitor_thread = threading.Thread(
        target=monitor_log_file,
        daemon=True
    )

    monitor_thread.start()

    return True


# Stop monitoring
def stop_monitoring_process():

    if monitor_thread and monitor_thread.is_alive():

        stop_monitoring.set()

        monitor_thread.join(timeout=3)

        return True

    return False


# Check monitoring status
def monitoring_status():

    return bool(
        monitor_thread and monitor_thread.is_alive()
    )