"""
VAJRA-CRS Tactical Mission Command Backend Server
Provides REST API and streaming telemetry for the Cyber Command HUD UI.
Zero external dependencies required (built on Python standard http.server + threading).
"""

import os, sys, json, time, threading
from typing import Any, Dict, List, Optional

WORKSPACE = r"C:\Users\Sejal Pandey\.gemini\antigravity\scratch\vajra_crs"
if WORKSPACE not in sys.path:
    sys.path.insert(0, WORKSPACE)

from http.server import HTTPServer, SimpleHTTPRequestHandler
from urllib.parse import urlparse, parse_qs
from vajra_core.orchestrator import VajraOrchestrator

FRONTEND_DIR = os.path.join(WORKSPACE, "frontend")

orchestrator = VajraOrchestrator(WORKSPACE)
latest_run_results = {}
active_pipeline_logs = []

class VajraAPIHandler(SimpleHTTPRequestHandler):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, directory=FRONTEND_DIR, **kwargs)

    def do_GET(self):
        parsed = urlparse(self.path)
        if parsed.path == "/api/targets":
            self._send_json(200, {
                k: {
                    "name": t.name,
                    "display_name": t.display_name,
                    "description": t.description,
                    "language": t.language,
                    "main_file": t.main_file,
                    "fuzz_grammar": t.fuzz_grammar
                } for k, t in orchestrator.targets.items()
            })
        elif parsed.path == "/api/status":
            self._send_json(200, {
                "system": "VAJRA-CRS v3.4 Sovereign Cyber-Reasoning Fabric",
                "status": "OPERATIONAL",
                "classification": "SECRET / RESTRICTED",
                "latest_runs": latest_run_results
            })
        elif parsed.path == "/api/logs":
            self._send_json(200, {"logs": active_pipeline_logs[-50:]})
        else:
            super().do_GET()

    def do_POST(self):
        parsed = urlparse(self.path)
        content_len = int(self.headers.get('Content-Length', 0))
        post_body = self.rfile.read(content_len) if content_len > 0 else b'{}'
        try:
            req_data = json.loads(post_body.decode('utf-8'))
        except Exception:
            req_data = {}

        target_name = req_data.get("target", "bms_gateway")
        mode = req_data.get("mode", "airgap")
        iters = int(req_data.get("iters", 80))

        if parsed.path == "/api/scan":
            t = orchestrator.targets.get(target_name)
            if not t:
                self._send_json(404, {"error": "Target not found"})
                return
            findings = orchestrator.sast.scan_file(target_name, t.main_file)
            self._send_json(200, {"findings": [f.to_dict() for f in findings]})

        elif parsed.path == "/api/fuzz":
            t = orchestrator.targets.get(target_name)
            if not t:
                self._send_json(404, {"error": "Target not found"})
                return
            orchestrator.compile_target(target_name)
            from vajra_core.discovery.fuzzer_engine import VajraFuzzer
            fuzzer = VajraFuzzer(target_name, t.binary_name, t.fuzz_grammar)
            crashes = fuzzer.run_fuzzing_campaign(max_iterations=iters)
            self._send_json(200, {
                "total_execs": fuzzer.total_executions,
                "crashes": crashes
            })

        elif parsed.path == "/api/auto":
            active_pipeline_logs.clear()
            def log_event(evt):
                active_pipeline_logs.append(evt)

            res = orchestrator.run_autonomous_pipeline(target_name, mode=mode, fuzz_iters=iters, event_cb=log_event)
            latest_run_results[target_name] = res
            self._send_json(200, res)

        else:
            self._send_json(404, {"error": "Endpoint not found"})

    def _send_json(self, code: int, data: Any):
        body = json.dumps(data, indent=2).encode('utf-8')
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

def start_server(port: int = 8000):
    server = HTTPServer(("0.0.0.0", port), VajraAPIHandler)
    print(f"[+] VAJRA-CRS Mission Command C2 Server running at http://localhost:{port}")
    server.serve_forever()

if __name__ == "__main__":
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 8000
    start_server(port)
