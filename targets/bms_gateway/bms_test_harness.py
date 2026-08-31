#!/usr/bin/env python3
import sys, subprocess, os, tempfile

def build_packet(cmd: int, payload: bytes) -> bytes:
    magic = b'\x56'
    cmd_byte = bytes([cmd])
    length_bytes = len(payload).to_bytes(2, 'little')
    return magic + cmd_byte + length_bytes + payload

def run_target(binary_path: str, packet: bytes):
    with tempfile.NamedTemporaryFile(delete=False) as f:
        f.write(packet)
        tmp_name = f.name
    try:
        res = subprocess.run([binary_path, tmp_name], capture_output=True, text=True, timeout=5)
        return res.returncode, res.stdout, res.stderr
    except subprocess.TimeoutExpired:
        return -9, '', 'TIMEOUT'
    finally:
        if os.path.exists(tmp_name):
            try:
                os.remove(tmp_name)
            except Exception:
                pass

def run_regression_suite(binary_path: str):
    print("[+] Running BMS Gateway Operational Regression Suite...")
    tests = [
        ("Test 1: Normal Heartbeat", build_packet(0x01, b"PING_SECTOR_4"), 0, "BMS_HEARTBEAT_ACK"),
        ("Test 2: Standard Grid Coordinate Update", build_packet(0x02, b"GRID_34N_76E_ALT_4200M"), 0, "BMS_GRID_INGEST"),
        ("Test 3: Short Tactical Audit Log", build_packet(0x03, b"STATUS_NORMAL_OPS"), 0, "BMS_AUDIT"),
        ("Test 4: High Readiness Unit Telemetry", build_packet(0x02, b"GRID_28N_77E_PATROL"), 0, "registered successfully"),
    ]
    passed = 0
    details = []
    for name, pkt, exp_rc, exp_out in tests:
        rc, out, err = run_target(binary_path, pkt)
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
        print("Usage: bms_test_harness.py <binary_path>")
        sys.exit(1)
    ok, details = run_regression_suite(sys.argv[1])
    sys.exit(0 if ok else 1)
