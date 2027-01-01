# MiniSIEM – Security Monitoring and Threat Detection Platform

MiniSIEM is a Python-based Security Information and Event Management (SIEM) project designed to monitor authentication logs, identify suspicious login activities, generate security alerts, and support basic security incident investigation.

The project demonstrates fundamental Security Operations Center (SOC) monitoring and threat detection concepts through a simulated security environment.

## Key Features

- **Log Collection:** Monitors authentication log files for new security events.
- **Log Parsing:** Extracts timestamps, usernames, event types, and source IP addresses.
- **Threat Detection:** Implements six rule-based detection mechanisms to identify suspicious login behaviour.
- **Alert Management:** Generates security alerts with severity levels and investigation statuses.
- **Database Storage:** Stores security events and alerts using SQLite.
- **REST API:** Provides backend functionality through FastAPI endpoints.
- **Security Dashboard:** Displays event statistics, security alerts, charts, and investigation information.
- **Alert Investigation:** Supports analyst assignment, investigation notes, and resolution details.
- **Event Cleanup:** Maintains a rolling in-memory monitoring window by removing older events.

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
│   │   └── alert_manager.py
│   ├── collectors/
│   │   └── log_collector.py
│   ├── database/
│   │   └── db_manager.py
│   ├── detectors/
│   │   ├── rule_engine.py
│   │   └── threat_detector.py
│   ├── parser/
│   │   └── log_parser.py
│   ├── reports/
│   │   └── report_generator.py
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

### Prerequisites

- Python 3.10 or later
- Git
- Visual Studio Code (recommended)

### 1. Clone the Repository

```powershell
git clone https://github.com/AdityaJoshi90/MiniSIEM.git
cd MiniSIEM
```

### 2. Create a Virtual Environment

```powershell
python -m venv venv
```

### 3. Install Dependencies

```powershell
.\venv\Scripts\python.exe -m pip install -r requirements.txt
```

### 4. Start the Backend

From the project root, run:

```powershell
.\venv\Scripts\python.exe -m uvicorn backend.api:app --reload
```

The backend will be available at:

- **Backend:** http://127.0.0.1:8000
- **API Documentation:** http://127.0.0.1:8000/docs
- **Health Check:** http://127.0.0.1:8000/api/health

### 5. Start the Frontend

Open a second terminal in the project root and run:

```powershell
.\venv\Scripts\python.exe -m http.server 5500
```

Open the dashboard in your browser:

http://127.0.0.1:5500/frontend/index.html

Keep both terminal windows running while using the application.

## Testing

Run the following test modules from the project root:

```powershell
.\venv\Scripts\python.exe -m tests.test_parser
.\venv\Scripts\python.exe -m tests.test_detection
.\venv\Scripts\python.exe -m tests.test_advanced_detection
.\venv\Scripts\python.exe -m tests.test_event_cleanup
.\venv\Scripts\python.exe -m tests.test_database
```

These tests cover log parsing, threat detection, event cleanup, and database operations.

## Learning Outcomes

This project demonstrates practical understanding of:

- Security log monitoring and analysis.
- Authentication attack detection.
- Rule-based threat detection.
- Security alert generation and management.
- REST API development using FastAPI.
- Database integration using SQLite.
- Basic security incident investigation workflows.
- Fundamental SOC monitoring concepts.

## Limitations

- Uses synthetic authentication logs for demonstration.
- Detection relies on predefined rules rather than machine learning.
- Designed as an educational project, not a production-ready SIEM.
- Does not currently integrate with enterprise log sources or external threat intelligence platforms.

## Future Improvements

- Integration with real system authentication logs.
- IP reputation and threat intelligence integration.
- Email or real-time security alert notifications.
- User authentication and role-based dashboard access.
- Advanced detection rules and automated incident response.

## Author

**Aditya Joshi**

Cybersecurity Enthusiast | Aspiring Security Analyst

Developed MiniSIEM as a hands-on cybersecurity project to explore security monitoring, authentication attack detection, rule-based threat analysis, and SOC operations.

**Technologies:** Python, FastAPI, SQLite, HTML5, CSS3, JavaScript, Chart.js.