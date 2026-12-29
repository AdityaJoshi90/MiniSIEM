# MiniSIEM – Security Monitoring and Threat Detection Platform

MiniSIEM is a Python-based Security Information and Event Management (SIEM) project designed to monitor authentication logs, identify suspicious login activities, generate security alerts, and support basic security incident investigation.

The project demonstrates fundamental SOC (Security Operations Center) monitoring and threat detection concepts through a simulated security environment.

## Key Features

- **Log Collection:** Monitors authentication log files for new security events.
- **Log Parsing:** Extracts timestamps, usernames, event types, and source IP addresses.
- **Threat Detection:** Uses six rule-based detection mechanisms to identify suspicious login behaviour.
- **Alert Management:** Generates alerts with severity levels and investigation statuses.
- **Database Storage:** Stores security events and alerts using SQLite.
- **REST API:** Provides backend endpoints using FastAPI.
- **Security Dashboard:** Displays event statistics, alerts, charts, and investigation information.
- **Alert Investigation:** Supports analyst assignment, investigation notes, and resolution details.
- **Event Cleanup:** Removes older events from the in-memory monitoring window.
## Dashboard Preview

The MiniSIEM dashboard provides a centralized view of security events,
detected threats, alert severity, and investigation status.

<!-- Add your dashboard screenshot here -->

## Threat Detection Rules

| Rule ID | Detection Rule | Severity |
|---|---|---|
| RULE001 | Multiple Failed Login Attempts | HIGH |
| RULE002 | Critical Brute-Force Attack | CRITICAL |
| RULE003 | Suspicious Login Sequence | HIGH |
| RULE004 | Multiple Account Targeting | HIGH |
| RULE005 | Password Spraying Attack | HIGH |
| RULE006 | Distributed Login Attack | HIGH |

## Technology Stack

- **Programming Language:** Python
- **Backend Framework:** FastAPI
- **Database:** SQLite
- **Frontend:** HTML5, CSS3, JavaScript
- **Data Visualization:** Chart.js
- **Development Environment:** Visual Studio Code
- **API Testing:** Swagger UI

## Project Structure

```text
MiniSIEM/
│
├── backend/
│   ├── alerts/
│   ├── collectors/
│   ├── database/
│   ├── detectors/
│   ├── parser/
│   ├── api.py
│   └── main.py
│
├── frontend/
│   ├── index.html
│   ├── style.css
│   └── script.js
│
├── sample_logs/
│   ├── auth.log
│   └── live_auth.log
│
├── tests/
│   ├── test_parser.py
│   ├── test_detection.py
│   ├── test_advanced_detection.py
│   ├── test_event_cleanup.py
│   └── test_database.py
│
├── requirements.txt
├── README.md
└── .gitignore
```

## Installation and Setup

### 1. Clone the Repository

```bash
git clone https://github.com/AdityaJoshi90/MiniSIEM.git
cd MiniSIEM
```

### 2. Create a Virtual Environment

```bash
python -m venv venv
```

### 3. Activate the Environment

Windows PowerShell:

```powershell
.\venv\Scripts\Activate.ps1
```

### 4. Install Dependencies

```bash
pip install -r requirements.txt
```

### 5. Start the Backend

```bash
python -m uvicorn backend.api:app --reload
```

Backend:

`http://127.0.0.1:8000`

API Documentation:

`http://127.0.0.1:8000/docs`

### 6. Start the Frontend

Open another terminal in the project root:

```bash
python -m http.server 5500
```

Dashboard:

`http://127.0.0.1:5500/frontend/index.html`

## Testing

Run the test modules from the project root:

```bash
python -m tests.test_parser
python -m tests.test_detection
python -m tests.test_advanced_detection
python -m tests.test_event_cleanup
python -m tests.test_database
```

## Learning Outcomes

This project demonstrates practical understanding of:

- Security log monitoring and analysis.
- Authentication attack detection.
- Rule-based threat detection.
- Security alert generation and management.
- REST API development.
- Database integration.
- Basic incident investigation workflows.
- SOC monitoring concepts.

## Limitations

- Uses synthetic authentication logs for demonstration.
- Detection is based on predefined rules rather than machine learning.
- Designed as an educational project, not a production-ready SIEM.
- Does not currently integrate with enterprise log sources or external threat intelligence platforms.

## Future Improvements

- Integration with real system authentication logs.
- IP reputation and threat intelligence integration.
- Email or real-time alert notifications.
- User authentication and role-based dashboard access.
- Advanced detection rules and automated incident response.

## Author

**Aditya Joshi**

Cybersecurity Enthusiast | Aspiring Security Analyst

Developed MiniSIEM as a hands-on cybersecurity project to explore security monitoring, authentication attack detection, rule-based threat analysis, and SOC operations.

**Technologies:** Python, FastAPI, SQLite, HTML, CSS, JavaScript.