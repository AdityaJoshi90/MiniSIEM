// ==========================================
// MiniSIEM - Frontend and Backend Integration
// ==========================================

let severityChart = null;
let eventChart = null;

const API_URL = "http://127.0.0.1:8000/api";


// ==========================================
// 1. Load Dashboard Statistics
// ==========================================

async function loadStatistics() {

    try {

        const response = await fetch(`${API_URL}/stats`);

        if (!response.ok) {
            throw new Error("Unable to load dashboard statistics.");
        }

        const data = await response.json();

        document.getElementById("total-events").textContent =
            data.total_events;

        document.getElementById("total-alerts").textContent =
            data.total_alerts;

        document.getElementById("high-alerts").textContent =
            data.severity_breakdown.HIGH || 0;

        document.getElementById("open-alerts").textContent =
            data.status_breakdown.OPEN || 0;

    } catch (error) {

        console.error("Error loading statistics:", error);

    }

}


// ==========================================
// 2. Load Security Alerts
// ==========================================

async function loadAlerts() {

    try {

        const response = await fetch(`${API_URL}/alerts`);

        if (!response.ok) {
            throw new Error("Unable to load security alerts.");
        }

        const alerts = await response.json();

        const table = document.getElementById("alerts-table");

        table.innerHTML = "";

        if (alerts.length === 0) {

            table.innerHTML =
                '<tr><td colspan="7">No alerts found.</td></tr>';

            return;
        }

        alerts.forEach(alert => {

            const row = document.createElement("tr");

            // Alert ID, Rule ID, Alert Type, Source IP

            [
                alert.alert_id,
                alert.rule_id,
                alert.alert_type,
                alert.source_ip
            ].forEach(value => {

                const cell = document.createElement("td");

                cell.textContent = value ?? "";

                row.appendChild(cell);

            });


            // Severity

            const severity = document.createElement("td");

            severity.textContent = alert.severity;

            severity.className =
                `severity-${alert.severity.toLowerCase()}`;

            row.appendChild(severity);


            // Status Dropdown

            const status = document.createElement("td");

            const statusSelect = document.createElement("select");

            ["OPEN", "INVESTIGATING", "RESOLVED"].forEach(value => {

                const option = document.createElement("option");

                option.value = value;
                option.textContent = value;

                statusSelect.appendChild(option);

            });

            statusSelect.value = alert.status;

            status.appendChild(statusSelect);

            row.appendChild(status);


            // Action Buttons

            const action = document.createElement("td");


            // Update Status Button

            const updateButton = document.createElement("button");

            updateButton.textContent = "Update";

            updateButton.addEventListener("click", () => {

                updateAlertStatus(
                    alert.alert_id,
                    statusSelect.value
                );

            });

            action.appendChild(updateButton);


            // Investigate Button

            const investigateButton = document.createElement("button");

            investigateButton.textContent = "Investigate";

            investigateButton.style.marginLeft = "5px";

            investigateButton.addEventListener("click", () => {

                openInvestigation(alert);

            });

            action.appendChild(investigateButton);

            row.appendChild(action);

            table.appendChild(row);

        });

    } catch (error) {

        console.error("Error loading alerts:", error);

    }

}


// ==========================================
// 3. Update Alert Status
// ==========================================

async function updateAlertStatus(alertId, newStatus) {

    try {

        const response = await fetch(
            `${API_URL}/alerts/${alertId}/status?new_status=${encodeURIComponent(newStatus)}`,
            {
                method: "PUT"
            }
        );

        if (!response.ok) {
            throw new Error("Unable to update alert status.");
        }

        alert("Alert status updated successfully!");

        await loadAlerts();
        await loadStatistics();

    } catch (error) {

        alert(error.message);

        console.error(error);

    }

}


// ==========================================
// 4. Open Alert Investigation Form
// ==========================================

function openInvestigation(alert) {

    document.getElementById("investigation-alert-id").value =
        alert.alert_id;

    document.getElementById("assigned-to").value =
        alert.assigned_to || "";

    document.getElementById("investigation-notes").value =
        alert.investigation_notes || "";

    document.getElementById("resolution-notes").value =
        alert.resolution_notes || "";

    document.getElementById("investigation-status").value =
        alert.status || "OPEN";

    document.getElementById("investigation-message").textContent =
        `Investigating Alert #${alert.alert_id}`;

    document.getElementById("investigation-section").scrollIntoView({
        behavior: "smooth"
    });

}


// ==========================================
// 5. Save Alert Investigation
// ==========================================

async function saveInvestigation() {

    const alertId =
        document.getElementById("investigation-alert-id").value;

    const assignedTo =
        document.getElementById("assigned-to").value.trim();

    const investigationNotes =
        document.getElementById("investigation-notes").value.trim();

    const resolutionNotes =
        document.getElementById("resolution-notes").value.trim();

    const newStatus =
        document.getElementById("investigation-status").value;

    const message =
        document.getElementById("investigation-message");


    // Check alert selection

    if (!alertId) {

        message.textContent =
            "Please select an alert using the Investigate button.";

        return;

    }


    // Prepare API parameters

    const parameters = new URLSearchParams({

        assigned_to: assignedTo,
        investigation_notes: investigationNotes,
        resolution_notes: resolutionNotes,
        new_status: newStatus

    });


    try {

        message.textContent = "Saving investigation...";

        const response = await fetch(
            `${API_URL}/alerts/${alertId}/investigation?${parameters.toString()}`,
            {
                method: "PUT"
            }
        );

        const result = await response.json();

        if (!response.ok) {

            throw new Error(
                result.detail || "Unable to save investigation."
            );

        }

        message.textContent =
            "Investigation saved successfully!";

        message.style.color = "green";

        alert("Alert investigation updated successfully!");


        // Refresh dashboard information

        await initializeDashboard();

    } catch (error) {

        message.textContent = error.message;

        message.style.color = "red";

        console.error("Investigation error:", error);

    }

}


// ==========================================
// 6. Load Security Events
// ==========================================

async function loadEvents() {

    try {

        const response = await fetch(`${API_URL}/events`);

        if (!response.ok) {
            throw new Error("Unable to load security events.");
        }

        const events = await response.json();

        const table = document.getElementById("events-table");

        table.innerHTML = "";

        if (events.length === 0) {

            table.innerHTML =
                '<tr><td colspan="5">No security events found.</td></tr>';

            return;

        }

        events.forEach(event => {

            const row = document.createElement("tr");

            [
                event.event_id,
                event.timestamp,
                event.event_type,
                event.username,
                event.source_ip
            ].forEach(value => {

                const cell = document.createElement("td");

                cell.textContent = value ?? "";

                row.appendChild(cell);

            });

            table.appendChild(row);

        });

    } catch (error) {

        console.error("Error loading events:", error);

    }

}


// ==========================================
// 7. Load Dashboard Charts
// ==========================================

async function loadCharts() {

    try {

        const statsResponse = await fetch(`${API_URL}/stats`);

        const eventsResponse = await fetch(`${API_URL}/events`);

        if (!statsResponse.ok || !eventsResponse.ok) {
            throw new Error("Unable to load chart information.");
        }

        const stats = await statsResponse.json();

        const events = await eventsResponse.json();


        // Alert Severity Distribution

        const severityData = stats.severity_breakdown || {};

        const severityLabels = Object.keys(severityData);

        const severityValues = Object.values(severityData);

        if (severityChart) {

            severityChart.destroy();

        }

        const severityContext =
            document.getElementById("severityChart");

        severityChart = new Chart(severityContext, {

            type: "doughnut",

            data: {

                labels: severityLabels,

                datasets: [{

                    label: "Number of Alerts",

                    data: severityValues,

                    backgroundColor: [
                        "#dc2626",
                        "#f59e0b",
                        "#16a34a",
                        "#2563eb"
                    ],

                    borderWidth: 1

                }]

            },

            options: {

                responsive: true,

                maintainAspectRatio: false

            }

        });


        // Security Event Analysis

        const eventCounts = {};

        events.forEach(event => {

            eventCounts[event.event_type] =
                (eventCounts[event.event_type] || 0) + 1;

        });

        if (eventChart) {

            eventChart.destroy();

        }

        const eventContext =
            document.getElementById("eventChart");

        eventChart = new Chart(eventContext, {

            type: "bar",

            data: {

                labels: Object.keys(eventCounts),

                datasets: [{

                    label: "Number of Events",

                    data: Object.values(eventCounts),

                    backgroundColor: "#2563eb"

                }]

            },

            options: {

                responsive: true,

                maintainAspectRatio: false,

                scales: {

                    y: {

                        beginAtZero: true,

                        ticks: {

                            precision: 0

                        }

                    }

                }

            }

        });

    } catch (error) {

        console.error("Error loading charts:", error);

    }

}


// ==========================================
// 8. Initialize Dashboard
// ==========================================

async function initializeDashboard() {

    await Promise.all([

        loadStatistics(),

        loadAlerts(),

        loadEvents(),

        loadCharts()

    ]);

}


// ==========================================
// 9. Automatic Dashboard Refresh
// ==========================================

initializeDashboard();

setInterval(initializeDashboard, 10000);