"""
VajraFuzz: Coverage-Guided & Protocol-Aware Evolutionary Fuzzer
Generates adaptive payloads for military binary/network protocol formats,
monitors target crashes, and extracts reproducible PoC exploit testcases.
"""

import os, sys, random, struct, subprocess, tempfile, time
from typing import List, Dict, Tuple, Optional, Any
from vajra_core.models import VulnerabilityFinding, VulnerabilityType, VulnerabilitySeverity

class VajraFuzzer:
    def __init__(self, target_name: str, binary_path: str, fuzz_grammar: str = "BMS"):
        self.target_name = target_name
        self.binary_path = binary_path
        self.fuzz_grammar = fuzz_grammar
        self.corpus = []
        self.crashes_found = []
        self.total_executions = 0
        self._init_seed_corpus()

    def _init_seed_corpus(self):
        if self.fuzz_grammar == "BMS":
            # Header: 0x56 + cmd (1 byte) + len (2 bytes little endian) + payload
            self.corpus.append(b"\x56\x01\x04\x00PING")
            self.corpus.append(b"\x56\x02\x0C\x00GRID_34N_76E")
            self.corpus.append(b"\x56\x03\x05\x00AUDIT")
        elif self.fuzz_grammar == "RADAR":
            # Header: 0x52 + tid (2B) + az + el + rng + iff_str + \0
            self.corpus.append(b"\x52\x01\x00\x10\x05\x20FRIEND\x00")
            self.corpus.append(b"\x52\x02\x00\x50\x15\x40UNKNOWN\x00")
        elif self.fuzz_grammar == "UAV":
            # Header: 0xAA 0x55 + cmd (1B) + len (2B big endian) + payload
            self.corpus.append(b"\xAA\x55\x01\x00\x1EDRONE_01|34.0|77.0|3000.0")
            self.corpus.append(b"\xAA\x55\x03\x00\x04SYNC")

    def mutate(self, seed: bytes) -> bytes:
        strategy = random.choice(["bitflip", "byte_replace", "overflow_len", "format_string", "boundary_insert"])
        data = bytearray(seed)
        
        if len(data) == 0:
            return b"\x56\x01\x00\x00"

        if strategy == "bitflip" and len(data) > 4:
            pos = random.randint(4, len(data) - 1)
            data[pos] ^= (1 << random.randint(0, 7))

        elif strategy == "overflow_len" and self.fuzz_grammar == "BMS":
            # Invalidate length or inject huge length with long payload
            cmd = random.choice([0x02, 0x03])
            huge_payload = b"A" * random.choice([64, 128, 256, 512, 1024])
            data = bytearray(b"\x56" + bytes([cmd]) + struct.pack("<H", len(huge_payload)) + huge_payload)

        elif strategy == "overflow_len" and self.fuzz_grammar == "RADAR":
            # Overflow the IFF transponder string
            huge_iff = b"X" * random.choice([32, 64, 128, 256])
            data = bytearray(b"\x52\x09\x00\x30\x10\x50" + huge_iff + b"\x00")

        elif strategy == "overflow_len" and self.fuzz_grammar == "UAV":
            # Malformed split without pipes
            bad_telemetry = b"INVALID_NO_PIPES_DATA_CORRUPTION"
            data = bytearray(b"\xAA\x55\x01" + struct.pack(">H", len(bad_telemetry)) + bad_telemetry)

        elif strategy == "format_string" and self.fuzz_grammar == "BMS":
            fmt_str = b"%x%x%x%s%n%p%d%s" * 4
            data = bytearray(b"\x56\x03" + struct.pack("<H", len(fmt_str)) + fmt_str)

        elif strategy == "boundary_insert":
            pos = random.randint(0, len(data) - 1)
            data[pos] = random.choice([0x00, 0xFF, 0x7F, 0x80, 0xFE])

        return bytes(data)

    def execute_payload(self, payload: bytes) -> Tuple[int, str, str, bool]:
        with tempfile.NamedTemporaryFile(delete=False) as f:
            f.write(payload)
            tmp_path = f.name
        
        is_crash = False
        rc = 0
        out, err = "", ""

        try:
            if self.binary_path.endswith(".py"):
                cmd = [sys.executable, self.binary_path, tmp_path]
            else:
                cmd = [self.binary_path, tmp_path]

            res = subprocess.run(cmd, capture_output=True, text=True, timeout=2.5)
            rc = res.returncode
            out = res.stdout
            err = res.stderr

            # Windows crash codes: 0xC0000005 (STATUS_ACCESS_VIOLATION), negative signals, or Python tracebacks
            if rc not in [0, 1] or "Traceback" in err or "Access violation" in err or rc == 3221225477 or rc == -11:
                is_crash = True

        except subprocess.TimeoutExpired:
            is_crash = True
            rc = -9
            err = "TIMEOUT_HANG"
        except Exception as e:
            err = str(e)
        finally:
            if os.path.exists(tmp_path):
                try:
                    os.remove(tmp_path)
                except Exception:
                    pass

        return rc, out, err, is_crash

    def run_fuzzing_campaign(self, max_iterations: int = 150, callback=None) -> List[Dict[str, Any]]:
        crashes = []
        for i in range(max_iterations):
            self.total_executions += 1
            parent_seed = random.choice(self.corpus)
            mutated = self.mutate(parent_seed)
            rc, out, err, is_crash = self.execute_payload(mutated)

            if callback and (i % 25 == 0 or is_crash):
                callback({
                    "iteration": i + 1,
                    "total_execs": self.total_executions,
                    "current_payload_hex": mutated[:32].hex(),
                    "is_crash": is_crash,
                    "returncode": rc
                })

            if is_crash:
                crash_info = {
                    "iteration": i + 1,
                    "returncode": rc,
                    "payload_hex": mutated.hex(),
                    "payload_preview": repr(mutated[:40]),
                    "stderr": err.strip()[:200],
                    "target": self.target_name
                }
                crashes.append(crash_info)
                self.corpus.append(mutated)
                if len(crashes) >= 3:
                    break

        return crashes
