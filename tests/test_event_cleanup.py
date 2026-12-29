from datetime import datetime

from backend.collectors.log_collector import cleanup_old_events


def test_event_cleanup():

    monitor_events = [
        {
            "timestamp": "2026-12-27 23:00:00",
            "event_type": "FAILED_LOGIN",
            "username": "admin",
            "source_ip": "192.168.1.10"
        },
        {
            "timestamp": "2026-12-27 23:15:00",
            "event_type": "FAILED_LOGIN",
            "username": "user1",
            "source_ip": "192.168.1.11"
        }
    ]

    current_time = datetime.strptime(
        "2026-12-27 23:16:00",
        "%Y-%m-%d %H:%M:%S"
    )

    cleanup_old_events(monitor_events, current_time)

    assert len(monitor_events) == 1

    assert monitor_events[0]["username"] == "user1"

    print("Old Event Cleanup: PASSED")
    print("Recent Event Retention: PASSED")


if __name__ == "__main__":

    test_event_cleanup()

    print("\nActual collector cleanup test completed!")