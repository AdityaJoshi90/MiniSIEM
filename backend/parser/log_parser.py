import re
import sys
from pathlib import Path


# Pattern used to identify authentication log entries
LOG_PATTERN = re.compile(
    r"(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}) "
    r"(FAILED_LOGIN|SUCCESS_LOGIN) "
    r"user=(\S+) ip=(\S+)"
)


def parse_log_line(line):

    match = LOG_PATTERN.search(line)

    if not match:
        return None

    timestamp = match.group(1)
    event_type = match.group(2)
    username = match.group(3)
    source_ip = match.group(4)

    return {
        "timestamp": timestamp,
        "event_type": event_type,
        "username": username,
        "source_ip": source_ip
    }


def parse_log_file(file_path):

    parsed_logs = []

    with open(file_path, "r", encoding="utf-8") as file:

        for line in file:

            event = parse_log_line(line.strip())

            if event:
                parsed_logs.append(event)

    return parsed_logs


# Execute parser independently for testing
if __name__ == "__main__":

    if len(sys.argv) != 2:
        print("Usage: python log_parser.py <log_file>")
        sys.exit(1)

    log_file = Path(sys.argv[1])

    if not log_file.is_file():
        print("Error: Log file not found.")
        sys.exit(1)

    events = parse_log_file(log_file)

    print("\n========== MiniSIEM Log Parser ==========\n")

    for event in events:
        print(event)

    print("\nTotal events parsed:", len(events))
