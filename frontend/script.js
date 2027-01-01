// ==========================================
// MiniSIEM - Frontend and Backend Integration
// ==========================================

let severityChart = null;
let eventChart = null;

const API_URL = "http://127.0.0.1:8000/api";


// ==========================================
// Helper: Display Table Messages
// ==========================================

function showTableMessage(table, message, colspan, type = "empty") {

    table.innerHTML = "";

    const row = document.createElement("tr");
    const cell = document.createElement("td");

    cell.colSpan = colspan;
    cell.textContent = message;
    cell.className = type === "error"
        ? "error-message"
        : "empty-message";

    row.appendChild(cell);
    table.appendChild(row);

}


// ==========================================
// 1. Live Monitoring Status
// ==========================================

async function loadMonitoringStatus() {

    const statusText = document.getElementById("monitor-status");
    const indicator = document.querySelector(".status-indicator");

    if (!statusText || !indicator) {
        return;
    }

    try {

        const response = await fetch(`${API_URL}/monitor/status`);

        if (!response.ok) {
            throw new Error("Unable to retrieve monitoring status.");
        }

        const data = await response.json();

        if (data.monitoring) {

            statusText.textContent = "Monitoring: RUNNING";

            indicator.classList.remove("stopped", "error");
            indicator.classList.add("running");

        } else {

            statusText.textContent = "Monitoring: STOPPED";

            indicator.classList.remove("running", "error");
            indicator.classList.add("stopped");

        }

    } catch (error) {

        statusText.textContent = "Monitoring: UNAVAILABLE";

        indicator.classList.remove("running", "stopped");
        indicator.classList.add("error");

        console.error("Monitoring status error:", error);

    }

}


// ==========================================
// 2. Load Dashboard Statistics
// ==========================================

async function loadStatistics() {

    try {

        const response = await fetch(`${API_URL}/stats`);

        if (!response.ok) {
            throw new Error("Unable to load dashboard statistics.");
        }

        const data = await response.json();

        document.getElementById("total-events").textContent =
            data.total_events ?? 0;

        document.getElementById("total-alerts").textContent =
            data.total_alerts ?? 0;

        document.getElementById("high-alerts").textContent =
            data.severity_breakdown?.HIGH ?? 0;

        document.getElementById("open-alerts").textContent =
            data.status_breakdown?.OPEN ?? 0;

    } catch (error) {

        console.error("Error loading statistics:", error);

        document.getElementById("total-events").textContent = "—";
        document.getElementById("total-alerts").textContent = "—";
        document.getElementById("high-alerts").textContent = "—";
        document.getElementById("open-alerts").textContent = "—";

    }

}


// ==========================================
// 3. Load Security Alerts
// ==========================================

async function loadAlerts() {

    const table = document.getElementById("alerts-table");

    try {

        const response = await fetch(`${API_URL}/alerts`);

        if (!response.ok) {
            throw new Error("Unable to load security alerts.");
        }

        const alerts = await response.json();

        if (!Array.isArray(alerts)) {
            throw new Error("Invalid security alerts response.");
        }

        table.innerHTML = "";

        if (alerts.length === 0) {

            showTableMessage(
                table,
                "No security alerts found.",
                7
            );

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

            const severityBadge = document.createElement("span");

            severityBadge.textContent = alert.severity ?? "UNKNOWN";

            severityBadge.className =
                `severity-${String(alert.severity || "unknown").toLowerCase()}`;

            severity.appendChild(severityBadge);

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

            statusSelect.value = alert.status || "OPEN";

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

        showTableMessage(
            table,
            "Unable to load security alerts. Please check the backend connection.",
            7,
            "error"
        );

    }

}


// ==========================================
// 4. Update Alert Status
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

        console.error("Alert update error:", error);

    }

}


// ==========================================
// 5. Open Alert Investigation Form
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
// 6. Save Alert Investigation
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

        message.style.color = "red";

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

        message.style.color = "#2563eb";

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
// 7. Load Security Events
// ==========================================

async function loadEvents() {

    const table = document.getElementById("events-table");

    try {

        const response = await fetch(`${API_URL}/events`);

        if (!response.ok) {
            throw new Error("Unable to load security events.");
        }

        const events = await response.json();

        if (!Array.isArray(events)) {
            throw new Error("Invalid security events response.");
        }

        table.innerHTML = "";

        if (events.length === 0) {

            showTableMessage(
                table,
                "No security events found.",
                5
            );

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

        showTableMessage(
            table,
            "Unable to load security events. Please check the backend connection.",
            5,
            "error"
        );

    }

}


// ==========================================
// 8. Load Dashboard Charts
// ==========================================

async function loadCharts() {

    try {

        const statsResponse = await fetch(`${API_URL}/stats`);

        const eventsResponse = await fetch(`${API_URL}/events`);

        if (!statsResponse.ok || !eventsResponse.ok) {
            throw new Error("Unable to load chart information.");
        }

        if (typeof Chart === "undefined") {
            throw new Error("Chart.js library is unavailable.");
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
// 9. Initialize Dashboard
// ==========================================

async function initializeDashboard() {

    await Promise.all([

        loadMonitoringStatus(),
        loadStatistics(),
        loadAlerts(),
        loadEvents(),
        loadCharts()

    ]);

}


// ==========================================
// 10. Automatic Dashboard Refresh
// ==========================================

initializeDashboard();

setInterval(initializeDashboard, 10000);