document.addEventListener("DOMContentLoaded", () => {
    // ---------------------------------------------------------
    // 1. SIDEBAR (Mobile toggle + Active link highlight)
    // ---------------------------------------------------------
    const sidebar = document.getElementById("sidebar");
    const toggleSidebarBtn = document.getElementById("btn-toggle-sidebar");
    const navLinks = document.querySelectorAll(".nav-link");

    if (toggleSidebarBtn && sidebar) {
        toggleSidebarBtn.addEventListener("click", () => {
            sidebar.classList.toggle("open");
        });
    }

    navLinks.forEach((link) => {
        link.addEventListener("click", () => {
            navLinks.forEach((item) => item.classList.remove("active"));
            link.classList.add("active");
            if (sidebar) sidebar.classList.remove("open");
        });
    });

    // ---------------------------------------------------------
    // 2. UPLOAD FORM (Feedback vizual la trimitere)
    // ---------------------------------------------------------
    const detectForm = document.getElementById("detect-form");
    const detectBtn = document.getElementById("btn-detect");

    if (detectForm && detectBtn) {
        detectForm.addEventListener("submit", () => {
            detectBtn.textContent = "Analyzing...";
            detectBtn.disabled = true;
            detectBtn.style.opacity = "0.75";
        });
    }

    // ---------------------------------------------------------
    // 3. THREAT INTELLIGENCE (Verificare IOC / IP)
    // ---------------------------------------------------------
    const ipForm = document.getElementById("ip-form");
    const ipInput = document.getElementById("ip-address");
    const ipResult = document.getElementById("ip-result");
    const clearIpBtn = document.getElementById("btn-clear-ip");
    const refreshHistoryBtn = document.getElementById("refresh-history");

    async function loadIpHistory() {
        const tbody = document.getElementById("checked-ips-body");
        if (!tbody) return;

        try {
            const response = await fetch("/checked-ips");
            if (!response.ok) {
                throw new Error("Failed to fetch history");
            }
            const records = await response.json();

            tbody.innerHTML = "";

            if (!Array.isArray(records) || records.length === 0) {
                tbody.innerHTML = '<tr><td colspan="3">No history available.</td></tr>';
                return;
            }

            records.forEach((record) => {
                const row = document.createElement("tr");

                const dateCell = document.createElement("td");
                dateCell.textContent = record.Date || "-";

                const ipCell = document.createElement("td");
                ipCell.textContent = record.IP || "-";

                const statusCell = document.createElement("td");
                const rawStatus = record["Malicious Status"] || "UNKNOWN";
                const badge = document.createElement("span");
                badge.classList.add("badge");

                const upper = rawStatus.toUpperCase();
                if (upper.includes("MATCH") && !upper.includes("NO_MATCH")) {
                    badge.classList.add("badge-high");
                } else if (upper.includes("NO_MATCH") || upper.includes("CLEAN")) {
                    badge.classList.add("badge-safe");
                } else {
                    badge.classList.add("badge-medium");
                }
                badge.textContent = rawStatus;
                statusCell.appendChild(badge);

                row.appendChild(dateCell);
                row.appendChild(ipCell);
                row.appendChild(statusCell);
                tbody.appendChild(row);
            });
        } catch (error) {
            console.error("History loading error:", error);
            tbody.innerHTML = '<tr><td colspan="3">Could not load history.</td></tr>';
        }
    }

    if (ipForm && ipInput && ipResult) {
        ipForm.addEventListener("submit", async (event) => {
            event.preventDefault();

            const ip = ipInput.value.trim();
            if (!ip) {
                ipResult.textContent = "Please enter an IP address or IOC.";
                ipResult.style.borderColor = "var(--secondary)";
                return;
            }

            ipResult.textContent = "Checking indicator...";
            ipResult.style.borderColor = "var(--primary)";
            ipResult.style.color = "var(--text-main)";

            try {
                const response = await fetch("/check-ip?ip=" + encodeURIComponent(ip));
                const data = await response.json();

                if (!response.ok) {
                    ipResult.textContent = data.error || "IP check failed.";
                    ipResult.style.borderColor = "var(--secondary)";
                    ipResult.style.color = "#ff6b81";
                    return;
                }

                if (data.status === "MATCH") {
                    let message = `THREAT DETECTED | IOC: ${data.ip}`;
                    if (data.details) {
                        message +=
                            ` | Malware: ${data.details.malware_printable || "Unknown"}` +
                            ` | Threat: ${data.details.threat_type_desc || "Unknown"}` +
                            ` | Confidence: ${data.details.confidence_level ?? "Unknown"}`;
                    }
                    ipResult.textContent = message;
                    ipResult.style.borderColor = "var(--secondary)";
                    ipResult.style.color = "#ff6b81";
                } else if (data.status === "NO_MATCH") {
                    ipResult.textContent = `No threat found for: ${data.ip}`;
                    ipResult.style.borderColor = "var(--accent)";
                    ipResult.style.color = "var(--accent)";
                } else {
                    ipResult.textContent = `Status: ${data.status} | ${data.error || ""}`;
                    ipResult.style.borderColor = "var(--primary)";
                }

                loadIpHistory();
            } catch (error) {
                console.error("IP check error:", error);
                ipResult.textContent = "Could not connect to the server.";
                ipResult.style.borderColor = "var(--secondary)";
                ipResult.style.color = "#ff6b81";
            }
        });
    }

    if (clearIpBtn && ipInput && ipResult) {
        clearIpBtn.addEventListener("click", () => {
            ipInput.value = "";
            ipResult.textContent = "Waiting for query...";
            ipResult.style.borderColor = "var(--border)";
            ipResult.style.color = "var(--text-main)";
        });
    }

    if (refreshHistoryBtn) {
        refreshHistoryBtn.addEventListener("click", loadIpHistory);
    }

    // Incarca istoricul automat la deschiderea paginii
    loadIpHistory();

    // ---------------------------------------------------------
    // 4. ALERTS & EXPORT BUTTONS
    // ---------------------------------------------------------
    const clearAlertsBtn = document.getElementById("btn-clear-alerts");
    const alertsSection = document.getElementById("section-alerts");
    if (clearAlertsBtn && alertsSection) {
        clearAlertsBtn.addEventListener("click", () => {
            const list = alertsSection.querySelector(".attacks-list");
            if (list) {
                list.innerHTML =
                    '<div class="attack-row"><span>Alerts cleared from current view.</span><span class="badge badge-safe">CLEARED</span></div>';
            }
        });
    }

    const exportReportBtn = document.getElementById("btn-export-report");
    if (exportReportBtn) {
        exportReportBtn.addEventListener("click", () => {
            window.print();
        });
    }

    // ---------------------------------------------------------
    // 5. CHARTS (Chart.js)
    // ---------------------------------------------------------
    const dataEl = document.getElementById("dateGrafice");
    if (dataEl && typeof Chart === "undefined"){
        const d = dataEl.dataset;
    const traficBenign = Number(d.traficBenign) || 0;
    const traficMalitios = Number(d.traficMalitios) || 0;

    const attackValues = [
        Number(d.dosHulk) || 0,
        Number(d.ddos) || 0,
        Number(d.portscan) || 0,
        Number(d.dosGoldeneye) || 0,
        Number(d.ftpPatator) || 0,
        Number(d.dosSlowloris) || 0,
        Number(d.dosSlowhttptest) || 0,
        Number(d.sshPatator) || 0,
        Number(d.bot) || 0,
        Number(d.webBruteForce) || 0,
        Number(d.webXss) || 0,
    ];

    const traficCanvas = document.getElementById("traficChart");
    if (traficCanvas) {
        new Chart(traficCanvas, {
            type: "doughnut",
            data: {
                labels: ["Benign Traffic", "Malicious Traffic"],
                datasets: [
                    {
                        data: [traficBenign, traficMalitios],
                        backgroundColor: ["#35e718", "#e71835"],
                        borderColor: "#090e1f",
                        borderWidth: 2,
                        hoverOffset: 8,
                    },
                ],
            },
            options: {
                responsive: true,
                plugins: {
                    legend: {
                        labels: { color: "#eef2ff" },
                    },
                },
            },
        });
    }

    const atacuriCanvas = document.getElementById("atacuriChart");
    if (atacuriCanvas) {
        new Chart(atacuriCanvas, {
            type: "bar",
            data: {
                labels: [
                    "DoS Hulk",
                    "DDoS",
                    "PortScan",
                    "DoS GoldenEye",
                    "FTP Patator",
                    "Slowloris",
                    "Slowhttptest",
                    "SSH Patator",
                    "Bot",
                    "Web Brute Force",
                    "Web XSS",
                ],
                datasets: [
                    {
                        label: "Detections",
                        data: attackValues,
                        backgroundColor: "rgba(24, 53, 231, 0.78)",
                        borderColor: "#1835e7",
                        borderWidth: 1,
                        borderRadius: 6,
                        hoverBackgroundColor: "#e71835",
                    },
                ],
            },
            options: {
                responsive: true,
                plugins: {
                    legend: {
                        labels: { color: "#eef2ff" },
                    },
                },
                scales: {
                    x: {
                        ticks: { color: "#8b95b5" },
                        grid: { color: "rgba(255, 255, 255, 0.05)" },
                    },
                    y: {
                        beginAtZero: true,
                        ticks: { color: "#8b95b5", precision: 0 },
                        grid: { color: "rgba(255, 255, 255, 0.05)" },
                    },
                },
            },
        });
    }
    } 

    
    // ---------------------------------------------------------
    // 6. LIVE CAPTURE (Start / Stop / Status Polling)
    // ---------------------------------------------------------
    const btnLiveStart = document.getElementById("btn-live-start");
    const btnLiveStop = document.getElementById("btn-live-stop");
    const liveStatusBadge = document.getElementById("live-status-badge");
    const liveLastUpdate = document.getElementById("live-last-update");
    const lastCyclePackets = document.getElementById("live-packets");
    const currentFlow = document.getElementById("live-total");
    const currentBenign = document.getElementById("live-benign");
    const currentMalicious = document.getElementById("live-malicious");
    const totalPackets = document.getElementById("total-packets")
    const totalBenign = document.getElementById("benign-packets")
    const totalMalicious = document.getElementById("malicious-packets")
    const totalFlow = document.getElementById("total-flow")
    let liveInterval = null;

    function setLiveBadge(status) {
        if (!liveStatusBadge) return;
        liveStatusBadge.textContent = status;
        liveStatusBadge.classList.remove("badge-safe", "badge-medium", "badge-high");

        if (status === "RUNNING") {
            liveStatusBadge.classList.add("badge-safe");
        } else {
            liveStatusBadge.classList.add("badge-medium");
        }
    }

    async function fetchLiveStatus() {
        try {
            const response = await fetch("/live/status");
            if (!response.ok) return;
            const data = await response.json();

            setLiveBadge(data.latest_traffic.status || "STOPPED");

            if (liveLastUpdate) {
                liveLastUpdate.textContent = "Last update: " + (data.latest_traffic.last_update || "-");
            }
            if (lastCyclePackets) lastCyclePackets.textContent = data.latest_traffic.packets_captured ?? 0;
            if (currentFlow) currentFlow.textContent = data.latest_traffic.total_traffic ?? 0;
            if (currentBenign) currentBenign.textContent = data.latest_traffic.benign_traffic ?? 0;
            if (currentMalicious) currentMalicious.textContent = data.latest_traffic.malicious_traffic ?? 0;
            if(totalPackets) totalPackets.textContent = data.total_traffic_analyzed.total_packets ?? 0
            if(totalBenign) totalBenign.textContent = data.total_traffic_analyzed.benign_traffic ?? 0
            if(totalMalicious) totalMalicious.textContent = data.total_traffic_analyzed.malicious_traffic ?? 0
            if(totalFlow) totalFlow.textContent = data.total_traffic_analyzed.total_traffic
            if (data.latest_traffic.status === "RUNNING") {
                if (btnLiveStart) btnLiveStart.disabled = true;
                if (btnLiveStop) btnLiveStop.disabled = false;
            } else {
                if (btnLiveStart) btnLiveStart.disabled = false;
                if (btnLiveStop) btnLiveStop.disabled = true;
                if (liveInterval) {
                    clearInterval(liveInterval);
                    liveInterval = null;
                }
            }
        } catch (error) {
            console.error("Live status error:", error);
        }
    }

    if (btnLiveStart) {
        btnLiveStart.addEventListener("click", async () => {
            try {
                const response = await fetch("/live/start", { method: "POST" });
                if (!response.ok) return;

                setLiveBadge("RUNNING");
                btnLiveStart.disabled = true;
                if (btnLiveStop) btnLiveStop.disabled = false;

                fetchLiveStatus();
                if (!liveInterval) {
                    liveInterval = setInterval(fetchLiveStatus, 5000);
                }
            } catch (error) {
                console.error("Failed to start live capture:", error);
            }
        });
    }

    if (btnLiveStop) {
        btnLiveStop.addEventListener("click", async () => {
            try {
                const response = await fetch("/live/stop", { method: "POST" });
                if (!response.ok) return;

                setLiveBadge("STOPPED");
                if (btnLiveStart) btnLiveStart.disabled = false;
                btnLiveStop.disabled = true;

                if (liveInterval) {
                    clearInterval(liveInterval);
                    liveInterval = null;
                }
            } catch (error) {
                console.error("Failed to stop live capture:", error);
            }
        });
    }

    // Sincronizeaza statusul la incarcarea paginii (in caz ca captura deja ruleaza)
    fetchLiveStatus();

});