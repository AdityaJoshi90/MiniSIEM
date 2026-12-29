from backend.detectors.threat_detector import detect_threats


# RULE005: Password Spraying Test
def test_password_spraying():

    events = []

    usernames = ["admin", "user1", "user2", "user3", "user4"]

    for index, username in enumerate(usernames):

        events.append({
            "timestamp": f"2026-12-27 19:0{index}:00",
            "event_type": "FAILED_LOGIN",
            "username": username,
            "source_ip": "192.168.1.70"
        })

    alerts = detect_threats(events)

    assert any(
        alert["rule_id"] == "RULE005"
        for alert in alerts
    )

    print("RULE005 Password Spraying: PASSED")


# RULE006: Distributed Login Attack Test
def test_distributed_login():

    events = []

    ips = [
        "192.168.1.71",
        "192.168.1.72",
        "192.168.1.73"
    ]

    for index, ip in enumerate(ips):

        events.append({
            "timestamp": f"2026-12-27 19:0{index}:00",
            "event_type": "FAILED_LOGIN",
            "username": "admin",
            "source_ip": ip
        })

    alerts = detect_threats(events)

    assert any(
        alert["rule_id"] == "RULE006"
        for alert in alerts
    )

    print("RULE006 Distributed Login Attack: PASSED")


# RULE001: Failed logins within five minutes
def test_rule001_within_window():

    events = []

    for minute in [0, 2, 4]:

        events.append({
            "timestamp": f"2026-12-27 20:{minute:02d}:00",
            "event_type": "FAILED_LOGIN",
            "username": "admin",
            "source_ip": "192.168.1.80"
        })

    alerts = detect_threats(events)

    assert any(
        alert["rule_id"] == "RULE001"
        for alert in alerts
    )

    print("RULE001 Within Five Minutes: PASSED")


# RULE001: Failed logins outside five minutes
def test_rule001_outside_window():

    events = []

    timestamps = [
        "2026-12-27 20:00:00",
        "2026-12-27 20:06:00",
        "2026-12-27 20:12:00"
    ]

    for timestamp in timestamps:

        events.append({
            "timestamp": timestamp,
            "event_type": "FAILED_LOGIN",
            "username": "admin",
            "source_ip": "192.168.1.81"
        })

    alerts = detect_threats(events)

    assert not any(
        alert["rule_id"] == "RULE001"
        for alert in alerts
    )

    print("RULE001 Outside Five Minutes: PASSED")


# RULE004: Three accounts targeted within ten minutes
def test_rule004_within_window():

    events = []

    usernames = ["admin", "user1", "user2"]

    for index, username in enumerate(usernames):

        events.append({
            "timestamp": f"2026-12-27 21:0{index}:00",
            "event_type": "FAILED_LOGIN",
            "username": username,
            "source_ip": "192.168.1.90"
        })

    alerts = detect_threats(events)

    assert any(
        alert["rule_id"] == "RULE004"
        for alert in alerts
    )

    print("RULE004 Within Ten Minutes: PASSED")


# RULE004: Three accounts targeted outside ten minutes
def test_rule004_outside_window():

    events = []

    test_data = [
        ("2026-12-27 21:00:00", "admin"),
        ("2026-12-27 21:06:00", "user1"),
        ("2026-12-27 21:12:00", "user2")
    ]

    for timestamp, username in test_data:

        events.append({
            "timestamp": timestamp,
            "event_type": "FAILED_LOGIN",
            "username": username,
            "source_ip": "192.168.1.91"
        })

    alerts = detect_threats(events)

    assert not any(
        alert["rule_id"] == "RULE004"
        for alert in alerts
    )

    print("RULE004 Outside Ten Minutes: PASSED")


# RULE003: Successful login within ten minutes
def test_rule003_within_window():

    events = [
        {
            "timestamp": "2026-12-27 22:00:00",
            "event_type": "FAILED_LOGIN",
            "username": "admin",
            "source_ip": "192.168.1.100"
        },
        {
            "timestamp": "2026-12-27 22:05:00",
            "event_type": "SUCCESS_LOGIN",
            "username": "admin",
            "source_ip": "192.168.1.100"
        }
    ]

    alerts = detect_threats(events)

    assert any(
        alert["rule_id"] == "RULE003"
        for alert in alerts
    )

    print("RULE003 Within Ten Minutes: PASSED")


# RULE003: Successful login outside ten minutes
def test_rule003_outside_window():

    events = [
        {
            "timestamp": "2026-12-27 22:00:00",
            "event_type": "FAILED_LOGIN",
            "username": "admin",
            "source_ip": "192.168.1.101"
        },
        {
            "timestamp": "2026-12-27 22:15:00",
            "event_type": "SUCCESS_LOGIN",
            "username": "admin",
            "source_ip": "192.168.1.101"
        }
    ]

    alerts = detect_threats(events)

    assert not any(
        alert["rule_id"] == "RULE003"
        for alert in alerts
    )

    print("RULE003 Outside Ten Minutes: PASSED")


# RULE002: Critical Brute Force Detection
def test_rule002_critical_brute_force():

    events = []

    for index in range(5):

        events.append({
            "timestamp": f"2026-12-27 23:0{index}:00",
            "event_type": "FAILED_LOGIN",
            "username": "admin",
            "source_ip": "192.168.1.200"
        })

    alerts = detect_threats(events)

    rule_ids = [alert["rule_id"] for alert in alerts]

    assert "RULE002" in rule_ids

    print("RULE002 Critical Brute Force: PASSED")


# Run all tests
if __name__ == "__main__":

    test_password_spraying()
    test_distributed_login()

    test_rule001_within_window()
    test_rule001_outside_window()

    test_rule004_within_window()
    test_rule004_outside_window()

    test_rule003_within_window()
    test_rule003_outside_window()

    test_rule002_critical_brute_force()

    print("\nAll advanced detection tests completed!")