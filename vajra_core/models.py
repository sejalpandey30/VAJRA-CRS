"""
VAJRA-CRS Core Data Models
Sovereign Cyber-Reasoning & Cyber-Immunity Fabric
"""

from dataclasses import dataclass, field
from enum import Enum
from typing import List, Dict, Optional, Any
import time

class VulnerabilityType(str, Enum):
    STACK_BUFFER_OVERFLOW = "STACK_BUFFER_OVERFLOW"
    HEAP_BUFFER_OVERFLOW = "HEAP_BUFFER_OVERFLOW"
    FORMAT_STRING = "FORMAT_STRING"
    INTEGER_OVERFLOW = "INTEGER_OVERFLOW"
    USE_AFTER_FREE = "USE_AFTER_FREE"
    OUT_OF_BOUNDS_READ = "OUT_OF_BOUNDS_READ"
    COMMAND_INJECTION = "COMMAND_INJECTION"
    UNSAFE_DESERIALIZATION = "UNSAFE_DESERIALIZATION"
    NULL_POINTER_DEREF = "NULL_POINTER_DEREF"

class VulnerabilitySeverity(str, Enum):
    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"

@dataclass
class VulnerabilityFinding:
    id: str
    target_name: str
    vuln_type: VulnerabilityType
    cwe_id: str
    severity: VulnerabilitySeverity
    title: str
    description: str
    file_path: str
    line_number: int
    code_snippet: str
    taint_trace: List[str] = field(default_factory=list)
    source_engine: str = "SAST"  # SAST, FUZZER, DAST, CORRELATED
    confidence: float = 0.95
    exploit_payload_hex: Optional[str] = None
    crash_signal: Optional[str] = None
    cvss_score: float = 8.5
    remediation_strategy: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        return {
            "id": self.id,
            "target_name": self.target_name,
            "vuln_type": self.vuln_type.value if hasattr(self.vuln_type, 'value') else str(self.vuln_type),
            "cwe_id": self.cwe_id,
            "severity": self.severity.value if hasattr(self.severity, 'value') else str(self.severity),
            "title": self.title,
            "description": self.description,
            "file_path": self.file_path,
            "line_number": self.line_number,
            "code_snippet": self.code_snippet,
            "taint_trace": self.taint_trace,
            "source_engine": self.source_engine,
            "confidence": self.confidence,
            "exploit_payload_hex": self.exploit_payload_hex,
            "crash_signal": self.crash_signal,
            "cvss_score": self.cvss_score,
            "remediation_strategy": self.remediation_strategy
        }

@dataclass
class PatchResult:
    patch_id: str
    target_name: str
    vuln_id: str
    file_path: str
    original_code: str
    patched_code: str
    unified_diff: str
    micro_patch_rule: str
    synthesis_engine: str  # "GEMINI_AI" or "SOVEREIGN_AIRGAP"
    reasoning_rationale: str
    safety_guarantees: List[str] = field(default_factory=list)
    timestamp: float = field(default_factory=time.time)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "patch_id": self.patch_id,
            "target_name": self.target_name,
            "vuln_id": self.vuln_id,
            "file_path": self.file_path,
            "original_code": self.original_code,
            "patched_code": self.patched_code,
            "unified_diff": self.unified_diff,
            "micro_patch_rule": self.micro_patch_rule,
            "synthesis_engine": self.synthesis_engine,
            "reasoning_rationale": self.reasoning_rationale,
            "safety_guarantees": self.safety_guarantees,
            "timestamp": self.timestamp
        }

@dataclass
class ProofResult:
    proof_id: str
    target_name: str
    vuln_id: str
    baseline_poc_verified: bool  # True if PoC crashed original binary
    patch_applied_cleanly: bool
    recompile_clean: bool
    poc_eliminated: bool         # True if PoC no longer crashes patched binary
    regression_passed: bool      # True if 100% of operational unit tests pass
    regression_summary: Dict[str, Any] = field(default_factory=dict)
    differential_invariant_pass: bool = True
    overall_proven: bool = False
    verification_time_ms: float = 0.0
    timestamp: float = field(default_factory=time.time)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "proof_id": self.proof_id,
            "target_name": self.target_name,
            "vuln_id": self.vuln_id,
            "baseline_poc_verified": self.baseline_poc_verified,
            "patch_applied_cleanly": self.patch_applied_cleanly,
            "recompile_clean": self.recompile_clean,
            "poc_eliminated": self.poc_eliminated,
            "regression_passed": self.regression_passed,
            "regression_summary": self.regression_summary,
            "differential_invariant_pass": self.differential_invariant_pass,
            "overall_proven": self.overall_proven,
            "verification_time_ms": self.verification_time_ms,
            "timestamp": self.timestamp
        }

@dataclass
class AttestationCertificate:
    cert_id: str
    timestamp: str
    target_name: str
    classification: str
    vulnerabilities_mitigated: List[Dict[str, Any]]
    source_sha256: str
    patch_sha256: str
    sbom_diff_sha256: str
    signature_ed25519: str
    verified_by: str
    compliance_standard: str = "MIL-STD-882E / CERT-C / Indian Defence Cyber Agency (DCA)"

    def to_dict(self) -> Dict[str, Any]:
        return {
            "cert_id": self.cert_id,
            "timestamp": self.timestamp,
            "target_name": self.target_name,
            "classification": self.classification,
            "vulnerabilities_mitigated": self.vulnerabilities_mitigated,
            "source_sha256": self.source_sha256,
            "patch_sha256": self.patch_sha256,
            "sbom_diff_sha256": self.sbom_diff_sha256,
            "signature_ed25519": self.signature_ed25519,
            "verified_by": self.verified_by,
            "compliance_standard": self.compliance_standard
        }

@dataclass
class TargetConfig:
    name: str
    display_name: str
    description: str
    language: str
    source_dir: str
    main_file: str
    compile_cmd: Optional[str]
    binary_name: Optional[str]
    harness_script: str
    fuzz_grammar: str
