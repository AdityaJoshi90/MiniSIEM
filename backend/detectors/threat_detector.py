from collections import defaultdict
from datetime import datetime, timedelta


TIME_FORMAT = "%Y-%m-%d %H:%M:%S"


def parse_timestamp(event):
    return datetime.strptime(event["timestamp"], TIME_FORMAT)


def detect_threats(events):

    alerts = []

    failed_attempts = defaultdict(list)
    targeted_users = defaultdict(set)
    user_failed_attempts = defaultdict(list)

    # Group failed login events
    for event in events:

        ip = event["source_ip"]
        username = event["username"]

        if event["event_type"] == "FAILED_LOGIN":

            failed_attempts[ip].append(event)

            targeted_users[ip].add(username)

            user_failed_attempts[username].append(event)

    # RULE001: Three failed login attempts within five minutes
    for ip, attempts in failed_attempts.items():

        sorted_attempts = sorted(
            attempts,
            key=parse_timestamp
        )

        for index in range(len(sorted_attempts)):

            start_time = parse_timestamp(sorted_attempts[index])

            window_end = start_time + timedelta(minutes=5)

            window_attempts = []

            for attempt in sorted_attempts[index:]:

                attempt_time = parse_timestamp(attempt)

                if attempt_time <= window_end:
                    window_attempts.append(attempt)
                else:
                    break

            if len(window_attempts) >= 3:

                alerts.append({
                    "rule_id": "RULE001",
                    "alert_type": "Multiple Failed Logins",
                    "source_ip": ip,
                    "attempts": len(window_attempts),
                    "severity": "HIGH",
                    "description": (
                        f"{len(window_attempts)} failed login attempts "
                        f"within five minutes from {ip}"
                    )
                })

                break

    # RULE002: Five failed attempts within five minutes
    for ip, attempts in failed_attempts.items():

        sorted_attempts = sorted(
            attempts,
            key=parse_timestamp
        )

        for index in range(len(sorted_attempts)):

            start_time = parse_timestamp(sorted_attempts[index])

            window_end = start_time + timedelta(minutes=5)

            count = 0

            for attempt in sorted_attempts[index:]:

                attempt_time = parse_timestamp(attempt)

                if attempt_time <= window_end:
                    count += 1
                else:
                    break

            if count >= 5:

                alerts.append({
                    "rule_id": "RULE002",
                    "alert_type": "Possible Brute-Force Attack",
                    "source_ip": ip,
                    "attempts": count,
                    "severity": "CRITICAL",
                    "description": (
                        f"{count} failed login attempts "
                        f"within five minutes from {ip}"
                    )
                })

                break

    # RULE003: Successful login after failed attempts
    # Same username and IP within ten minutes
    for ip, attempts in failed_attempts.items():

        successful_logins = [
            event for event in events
            if event["source_ip"] == ip
            and event["event_type"] == "SUCCESS_LOGIN"
        ]

        suspicious_attempts = []

        for failed in attempts:

            for success in successful_logins:

                time_difference = (
                    parse_timestamp(success)
                    - parse_timestamp(failed)
                )

                if (
                    failed["username"] == success["username"]
                    and timedelta(0) < time_difference <= timedelta(minutes=10)
                ):

                    suspicious_attempts.append(failed)
                    break

        if suspicious_attempts:

            alerts.append({
                "rule_id": "RULE003",
                "alert_type": "Suspicious Login Sequence",
                "source_ip": ip,
                "attempts": len(suspicious_attempts),
                "severity": "HIGH",
                "description": (
                    "Successful login detected within ten minutes "
                    "after failed login attempts for the same account "
                    f"from {ip}"
                )
            })

    # RULE004: One IP targeting three or more accounts
    # Within ten minutes
    for ip, attempts in failed_attempts.items():

        sorted_attempts = sorted(
            attempts,
            key=parse_timestamp
        )

        for index in range(len(sorted_attempts)):

            start_time = parse_timestamp(sorted_attempts[index])

            window_end = start_time + timedelta(minutes=10)

            usernames = set()

            for attempt in sorted_attempts[index:]:

                attempt_time = parse_timestamp(attempt)

                if attempt_time <= window_end:
                    usernames.add(attempt["username"])
                else:
                    break

            if len(usernames) >= 3:

                alerts.append({
                    "rule_id": "RULE004",
                    "alert_type": "Multiple Account Targeting",
                    "source_ip": ip,
                    "attempts": len(usernames),
                    "severity": "HIGH",
                    "description": (
                        f"Failed login attempts targeting "
                        f"{len(usernames)} accounts within ten minutes "
                        f"from {ip}"
                    )
                })

                break

    # RULE005: Password spraying
    # One IP targets five or more accounts within ten minutes
    for ip, attempts in failed_attempts.items():

        sorted_attempts = sorted(
            attempts,
            key=parse_timestamp
        )

        for index in range(len(sorted_attempts)):

            start_time = parse_timestamp(sorted_attempts[index])

            window_end = start_time + timedelta(minutes=10)

            usernames = set()

            for attempt in sorted_attempts[index:]:

                attempt_time = parse_timestamp(attempt)

                if attempt_time <= window_end:
                    usernames.add(attempt["username"])
                else:
                    break

            if len(usernames) >= 5:

                alerts.append({
                    "rule_id": "RULE005",
                    "alert_type": "Password Spraying Detected",
                    "source_ip": ip,
                    "attempts": len(usernames),
                    "severity": "HIGH",
                    "description": (
                        f"One IP attempted to access "
                        f"{len(usernames)} different accounts "
                        f"within ten minutes: {ip}"
                    )
                })

                break

    # RULE006: Distributed login attack
    # One account receives failures from three or more IPs
    # within ten minutes
    for username, attempts in user_failed_attempts.items():

        sorted_attempts = sorted(
            attempts,
            key=parse_timestamp
        )

        for index in range(len(sorted_attempts)):

            start_time = parse_timestamp(sorted_attempts[index])

            window_end = start_time + timedelta(minutes=10)

            source_ips = set()

            for attempt in sorted_attempts[index:]:

                attempt_time = parse_timestamp(attempt)

                if attempt_time <= window_end:
                    source_ips.add(attempt["source_ip"])
                else:
                    break

            if len(source_ips) >= 3:

                alerts.append({
                    "rule_id": "RULE006",
                    "alert_type": "Distributed Login Attack",
                    "source_ip": ", ".join(sorted(source_ips)),
                    "attempts": len(source_ips),
                    "severity": "HIGH",
                    "description": (
                        f"Account '{username}' received failed "
                        f"login attempts from {len(source_ips)} "
                        f"different IP addresses within ten minutes"
                    )
                })

                break

    return alerts