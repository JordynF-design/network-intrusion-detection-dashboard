// Dashboard data updater
async function updateDashboard() {
    try {
        const response = await fetch("/api/stats");
        const data = await response.json();

updateTrafficChart(data);

        document.getElementById("total-packets").textContent =
            data.total_packets;

        document.getElementById("active-ips").textContent =
            data.active_ips;

        document.getElementById("suspicious-events").textContent =
            data.suspicious_events;

        document.getElementById("protocol-count").textContent =
            data.protocol_count;

        const table = document.getElementById("activity-table");
        table.innerHTML = "";

        if (data.recent_activity.length === 0) {
            table.innerHTML = `
                <tr>
                    <td colspan="4">No network activity recorded yet.</td>
                </tr>
            `;
        } else {
            data.recent_activity.forEach(packet => {
                const row = document.createElement("tr");

                [
                    packet.source,
                    packet.destination,
                    packet.protocol,
                    packet.time
                ].forEach(value => {
                    const cell = document.createElement("td");
                    cell.textContent = value;
                    row.appendChild(cell);
                });

                table.appendChild(row);
            });
        }

        const alerts = document.getElementById("alerts-list");
        alerts.innerHTML = "";

        if (data.alerts.length === 0) {
            alerts.innerHTML =
                '<p class="empty-state">No security alerts recorded.</p>';
        } else {
            data.alerts.forEach(alert => {
                const item = document.createElement("p");
                item.className = "empty-state";
                item.textContent = `${alert.ip} — ${alert.reason}`;
                alerts.appendChild(item);
            });
        }

    } catch (error) {
        console.error("Dashboard update failed:", error);
    }
}

// Refresh dashboard data every 3 seconds
updateDashboard();
setInterval(updateDashboard, 3000);



// Network traffic chart
let trafficChart;

function updateTrafficChart(data) {
    const canvas = document.getElementById("traffic-canvas");

    if (!canvas) return;

    const labels = data.recent_activity.map(packet => packet.time);
    const packetCounts = data.recent_activity.map((_, index) => index + 1);

    if (trafficChart) {
        trafficChart.destroy();
    }

    trafficChart = new Chart(canvas, {
        type: "line",
        data: {
            labels: labels,
            datasets: [{
                label: "Network Packets",
                data: packetCounts,
                borderColor: "#38bdf8",
                backgroundColor: "rgba(56, 189, 248, 0.15)",
                tension: 0.3
            }]
        },
        options: {
            responsive: true,
            maintainAspectRatio: false
        }
    });
}