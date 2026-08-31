document.addEventListener("DOMContentLoaded", () => {
    let currentTarget = "bms_gateway";
    let targetsData = {};
    let pollingInterval = null;

    // Clock
    setInterval(() => {
        const d = new Date();
        document.getElementById("live-clock").textContent = d.toISOString().replace("T", " ").substring(11, 19) + " UTC";
    }, 1000);

    // Slider
    const slider = document.getElementById("fuzz-iters");
    const sliderVal = document.getElementById("fuzz-iters-val");
    slider.addEventListener("input", (e) => {
        sliderVal.textContent = `${e.target.value} Iterations`;
    });

    // Tab Navigation
    document.querySelectorAll(".tab-btn").forEach(btn => {
        btn.addEventListener("click", () => {
            document.querySelectorAll(".tab-btn").forEach(b => b.classList.remove("active"));
            document.querySelectorAll(".tab-content").forEach(c => c.classList.remove("active"));
            btn.classList.add("active");
            const tabId = btn.getAttribute("data-tab");
            document.getElementById(tabId).classList.add("active");
        });
    });

    // Load Targets
    async function loadTargets() {
        try {
            const res = await fetch("/api/targets");
            targetsData = await res.json();
            const container = document.getElementById("targets-container");
            container.innerHTML = "";

            for (const [key, t] of Object.entries(targetsData)) {
                const card = document.createElement("div");
                card.className = `target-card ${key === currentTarget ? 'active' : ''}`;
                card.innerHTML = `
                    <div class="target-title">
                        <span>${t.display_name}</span>
                        <span class="lang-tag">${t.language}</span>
                    </div>
                    <div class="target-desc">${t.description}</div>
                `;
                card.addEventListener("click", () => {
                    document.querySelectorAll(".target-card").forEach(c => c.classList.remove("active"));
                    card.classList.add("active");
                    currentTarget = key;
                    document.getElementById("metric-target").textContent = t.main_file.split('\\').pop();
                    appendLog("INFO", `Switched active target to: ${t.display_name}`);
                });
                container.appendChild(card);
            }
        } catch (e) {
            console.error("Failed to load targets", e);
        }
    }

    // Mission Logging
    function appendLog(stage, msg) {
        const logBox = document.getElementById("mission-log");
        const div = document.createElement("div");
        div.className = `log-line ${stage.toLowerCase()}`;
        const timeStr = new Date().toISOString().substring(11, 19);
        div.textContent = `[${timeStr}] [${stage.toUpperCase()}] ${msg}`;
        logBox.appendChild(div);
        logBox.scrollTop = logBox.scrollHeight;
    }

    // Button 1: Static SAST Scan
    document.getElementById("btn-scan").addEventListener("click", async () => {
        appendLog("DISCOVERY", `Triggering Static AST Scan on ${currentTarget}...`);
        try {
            const res = await fetch("/api/scan", {
                method: "POST",
                headers: {"Content-Type": "application/json"},
                body: JSON.stringify({target: currentTarget})
            });
            const data = await res.json();
            renderFindings(data.findings);
            appendLog("SUCCESS", `SAST Scan complete. Identified ${data.findings.length} vulnerabilities.`);
            // Switch to findings tab
            document.querySelector('[data-tab="tab-findings"]').click();
        } catch (e) {
            appendLog("ERROR", `Scan failed: ${e.message}`);
        }
    });

    // Button 2: Fuzzing Campaign
    document.getElementById("btn-fuzz").addEventListener("click", async () => {
        const iters = parseInt(slider.value);
        appendLog("FUZZ", `Launching VajraFuzz evolutionary mutator (${iters} iterations)...`);
        try {
            const res = await fetch("/api/fuzz", {
                method: "POST",
                headers: {"Content-Type": "application/json"},
                body: JSON.stringify({target: currentTarget, iters: iters})
            });
            const data = await res.json();
            document.getElementById("stat-crashes").textContent = data.crashes.length;
            appendLog("SUCCESS", `Fuzzing complete: ${data.total_execs} executions, ${data.crashes.length} crashes isolated.`);
        } catch (e) {
            appendLog("ERROR", `Fuzzing failed: ${e.message}`);
        }
    });

    // Button 3: Autonomous Find-Patch-Prove Loop
    document.getElementById("btn-auto").addEventListener("click", async () => {
        const iters = parseInt(slider.value);
        const mode = document.getElementById("reasoning-mode").value;
        appendLog("ORCHESTRATOR", `🚀 Launching Full Autonomous CRS Pipeline on ${currentTarget} (${mode.toUpperCase()})...`);
        
        // Start polling logs
        startPollingLogs();

        try {
            const res = await fetch("/api/auto", {
                method: "POST",
                headers: {"Content-Type": "application/json"},
                body: JSON.stringify({target: currentTarget, mode: mode, iters: iters})
            });
            const data = await res.json();
            clearInterval(pollingInterval);

            if (data.status === "SUCCESS") {
                renderFindings(data.findings);
                renderPatch(data.patch);
                renderProofAndCert(data.proof, data.certificate);
                appendLog("SUCCESS", `🎯 MISSION COMPLETE: Vulnerability Patched & Proven. Certificate ${data.certificate.cert_id} Issued!`);
            } else {
                appendLog("WARNING", `Pipeline returned status: ${data.status}`);
            }
        } catch (e) {
            clearInterval(pollingInterval);
            appendLog("ERROR", `Autonomous execution error: ${e.message}`);
        }
    });

    function startPollingLogs() {
        if (pollingInterval) clearInterval(pollingInterval);
        pollingInterval = setInterval(async () => {
            try {
                const res = await fetch("/api/logs");
                const d = await res.json();
                if (d.logs && d.logs.length > 0) {
                    const latest = d.logs[d.logs.length - 1];
                    appendLog(latest.stage, latest.message);
                }
            } catch (e) {}
        }, 1000);
    }

    function renderFindings(findings) {
        const tbody = document.getElementById("findings-table-body");
        tbody.innerHTML = "";
        document.getElementById("stat-vulns").textContent = findings.length;

        findings.forEach(f => {
            const tr = document.createElement("tr");
            tr.innerHTML = `
                <td><span class="badge-cwe">${f.cwe_id}</span></td>
                <td><span class="severity-${f.severity.toLowerCase()}">${f.severity}</span></td>
                <td><strong>${f.title}</strong></td>
                <td>L${f.line_number}</td>
                <td>${f.source_engine}</td>
                <td><span class="cvss-score">${f.cvss_score}</span></td>
            `;
            tr.addEventListener("click", () => {
                const box = document.getElementById("finding-detail-box");
                box.style.display = "block";
                document.getElementById("finding-detail-title").textContent = `Detail: ${f.title} (${f.cwe_id})`;
                document.getElementById("finding-detail-code").textContent = 
                    `Description: ${f.description}\n` +
                    `Remediation: ${f.remediation_strategy}\n\n` +
                    `Taint Trace:\n` + f.taint_trace.join("\n") + "\n\n" +
                    `Code Snippet:\n` + f.code_snippet;
            });
            tbody.appendChild(tr);
        });
    }

    function renderPatch(patch) {
        document.getElementById("meta-engine").textContent = patch.synthesis_engine;
        document.getElementById("meta-micropatch").textContent = patch.micro_patch_rule;
        document.getElementById("diff-content").textContent = patch.unified_diff || patch.patched_code;
    }

    function renderProofAndCert(proof, cert) {
        document.getElementById("stat-regression").textContent = proof.regression_passed ? "100% PASS" : "FAIL";
        document.getElementById("stat-proof").textContent = proof.overall_proven ? "PROVEN" : "UNPROVEN";

        document.getElementById("cert-id").textContent = cert.cert_id;
        document.getElementById("cert-target").textContent = cert.target_name;
        document.getElementById("cert-time").textContent = cert.timestamp;
        document.getElementById("cert-src-hash").textContent = cert.source_sha256;
        document.getElementById("cert-patch-hash").textContent = cert.patch_sha256;
        document.getElementById("cert-sig").textContent = cert.signature_ed25519;
    }

    loadTargets();
});
