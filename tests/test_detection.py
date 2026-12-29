from backend.detectors.threat_detector import detect_threats


def test_multiple_failed_logins():

    events = [
        {
            "timestamp": "2026-12-29 10:00:00",
            "event_type": "FAILED_LOGIN",
            "username": "admin",
            "source_ip": "192.168.1.50"
        },
        {
            "timestamp": "2026-12-29 10:01:00",
            "event_type": "FAILED_LOGIN",
            "username": "admin",
            "source_ip": "192.168.1.50"
        },
        {
            "timestamp": "2026-12-29 10:02:00",
            "event_type": "FAILED_LOGIN",
            "username": "admin",
            "source_ip": "192.168.1.50"
        }
    ]

    alerts = detect_threats(events)

    assert any(
        alert["rule_id"] == "RULE001"
        for alert in alerts
    )

    print("Multiple Failed Login Detection: PASSED")


if __name__ == "__main__":
    test_multiple_failed_logins()
    print("All basic detection tests completed!")