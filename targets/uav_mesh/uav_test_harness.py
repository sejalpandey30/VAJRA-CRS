#!/usr/bin/env python3
import sys, subprocess, os, tempfile, json, struct

def build_uav_packet(cmd: int, payload_str: str) -> bytes:
    payload_b = payload_str.encode('latin-1')
    hdr = b"\xAA\x55" + bytes([cmd]) + struct.pack(">H", len(payload_b))
    return hdr + payload_b

def run_uav_target(script_path: str, packet: bytes):
    with tempfile.NamedTemporaryFile(delete=False) as f:
        f.write(packet)
        tmp_name = f.name
    try:
        res = subprocess.run([sys.executable, script_path, tmp_name], capture_output=True, text=True, timeout=5)
        return res.returncode, res.stdout, res.stderr
    except subprocess.TimeoutExpired:
        return -9, '', 'TIMEOUT'
    finally:
        if os.path.exists(tmp_name):
            try:
                os.remove(tmp_name)
            except Exception:
                pass

def run_regression_suite(script_path: str):
    print("[+] Running UAV Swarm Router Operational Regression Suite...")
    tests = [
        ("Test 1: Standard Drone Telemetry Ingest", build_uav_packet(0x01, "DRONE_07|34.12|77.56|3200.0"), 0, "INGEST"),
        ("Test 2: Normal Swarm Heartbeat", build_uav_packet(0x03, "SWARM_PING_SYNC"), 0, "HEARTBEAT"),
        ("Test 3: Mission Waypoint Route Delta", build_uav_packet(0x02, "WP_SECTOR_BRAVO_9"), 0, "WAYPOINT"),
    ]
    passed = 0
    details = []
    for name, pkt, exp_rc, exp_out in tests:
        rc, out, err = run_uav_target(script_path, pkt)
        ok = (rc == exp_rc) and (exp_out in out or exp_out in err)
        if ok:
            print(f"  [PASS] {name}")
            passed += 1
            details.append({"test": name, "status": "PASSED"})
        else:
            print(f"  [FAIL] {name} (rc={rc}, out={out.strip()}, err={err.strip()})")
            details.append({"test": name, "status": "FAILED", "rc": rc, "out": out, "err": err})
    
    total = len(tests)
    print(f"[*] Result: {passed}/{total} operational regression tests passed.")
    return (passed == total), {"passed": passed, "total": total, "details": details}

if __name__ == '__main__':
    if len(sys.argv) < 2:
        print("Usage: uav_test_harness.py <script_path>")
        sys.exit(1)
    ok, details = run_regression_suite(sys.argv[1])
    sys.exit(0 if ok else 1)
