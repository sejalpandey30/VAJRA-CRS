#!/usr/bin/env python3
import sys, subprocess, os, tempfile

def build_radar_frame(tid: int, az: int, el: int, rng_factor: int, iff_str: bytes) -> bytes:
    magic = b'\x52'
    tid_bytes = tid.to_bytes(2, 'little')
    az_b = bytes([az & 0xFF])
    el_b = bytes([el & 0xFF])
    rng_b = bytes([rng_factor & 0xFF])
    return magic + tid_bytes + az_b + el_b + rng_b + iff_str + b'\x00'

def run_target(binary_path: str, frame: bytes):
    with tempfile.NamedTemporaryFile(delete=False) as f:
        f.write(frame)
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
    print("[+] Running Radar Telemetry Operational Regression Suite...")
    tests = [
        ("Test 1: Friendly Airborne Escort Track", build_radar_frame(101, 45, 10, 50, b"FRIEND_SU30"), 0, "FRIENDLY"),
        ("Test 2: Hostile Fast Inbound Intercept", build_radar_frame(204, 180, 25, 80, b"BOGEY_MACH2"), 0, "HOSTILE"),
        ("Test 3: Short Range Drone Target", build_radar_frame(305, 90, 5, 10, b"UAV_UNKNOWN"), 0, "VECTOR"),
        ("Test 4: High Altitude Recon Track", build_radar_frame(412, 270, 45, 120, b"RECON_HIGH"), 0, "RADAR TRACK"),
    ]
    passed = 0
    details = []
    for name, frame, exp_rc, exp_out in tests:
        rc, out, err = run_target(binary_path, frame)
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
        print("Usage: radar_test_harness.py <binary_path>")
        sys.exit(1)
    ok, details = run_regression_suite(sys.argv[1])
    sys.exit(0 if ok else 1)
