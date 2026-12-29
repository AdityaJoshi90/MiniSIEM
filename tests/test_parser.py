from pathlib import Path

from backend.parser.log_parser import parse_log_line, parse_log_file


# Test 1: Parse a failed login event
def test_failed_login():

    log = "2026-12-25 10:15:20 FAILED_LOGIN user=admin ip=192.168.1.10"

    event = parse_log_line(log)

    assert event is not None
    assert event["event_type"] == "FAILED_LOGIN"
    assert event["username"] == "admin"
    assert event["source_ip"] == "192.168.1.10"

    print("Failed Login Parsing: PASSED")


# Test 2: Parse a successful login event
def test_success_login():

    log = "2026-12-25 10:18:20 SUCCESS_LOGIN user=admin ip=192.168.1.10"

    event = parse_log_line(log)

    assert event is not None
    assert event["event_type"] == "SUCCESS_LOGIN"
    assert event["username"] == "admin"

    print("Successful Login Parsing: PASSED")


# Test 3: Handle invalid log entries
def test_invalid_log():

    log = "This is an invalid security log"

    event = parse_log_line(log)

    assert event is None

    print("Invalid Log Handling: PASSED")


# Test 4: Parse the complete sample log file
def test_sample_log_file():

    base_dir = Path(__file__).resolve().parents[1]
    log_file = base_dir / "sample_logs" / "auth.log"

    events = parse_log_file(log_file)

    assert len(events) == 6

    print("Sample Log File Parsing: PASSED")
    print("Total Events Parsed:", len(events))


if __name__ == "__main__":

    test_failed_login()
    test_success_login()
    test_invalid_log()
    test_sample_log_file()

    print("\nAll log parser tests completed!")