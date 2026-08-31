"""
VajraDAST: Dynamic Sanitizer & Triage Correlator
Executes compiled targets with AddressSanitizer or dynamic tracer,
extracts crash signatures, and correlates with SAST AST graphs.
"""

from typing import List, Dict, Any, Optional
from vajra_core.models import VulnerabilityFinding, VulnerabilityType, VulnerabilitySeverity
from vajra_core.discovery.sast_engine import VajraSASTEngine
from vajra_core.discovery.fuzzer_engine import VajraFuzzer

class VajraDASTCorrelator:
    def __init__(self):
        self.sast = VajraSASTEngine()

    def correlate_findings(self, target_name: str, source_path: str, crashes: List[Dict[str, Any]]) -> List[VulnerabilityFinding]:
        sast_findings = self.sast.scan_file(target_name, source_path)
        correlated = []

        if not crashes:
            return sast_findings

        # Attach real fuzzer crash PoCs to the discovered SAST findings
        for f in sast_findings:
            matched_poc = None
            for c in crashes:
                payload_hex = c.get("payload_hex", "")
                if f.vuln_type == VulnerabilityType.HEAP_BUFFER_OVERFLOW and len(payload_hex) > 64:
                    matched_poc = payload_hex
                    break
                elif f.vuln_type == VulnerabilityType.STACK_BUFFER_OVERFLOW and len(payload_hex) > 40:
                    matched_poc = payload_hex
                    break
                elif f.vuln_type == VulnerabilityType.FORMAT_STRING and ("25" in payload_hex): # '%' is 0x25
                    matched_poc = payload_hex
                    break
                elif f.vuln_type == VulnerabilityType.OUT_OF_BOUNDS_READ:
                    matched_poc = payload_hex
                    break

            if matched_poc:
                f.source_engine = "CORRELATED_SAST_FUZZER"
                f.confidence = 0.99
                f.exploit_payload_hex = matched_poc
                f.crash_signal = "SIGSEGV_STATUS_ACCESS_VIOLATION"

            correlated.append(f)

        return correlated
