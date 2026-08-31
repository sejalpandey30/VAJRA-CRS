"""
VAJRA-CRS Autonomous Cyber-Reasoning Orchestrator
Master control pipeline orchestrating end-to-end vulnerability discovery,
neuro-symbolic reasoning, automated program repair, and formal dual-harness verification.
"""

import os, sys, time, subprocess
from typing import Dict, List, Any, Optional, Callable
from vajra_core.models import (
    VulnerabilityFinding, PatchResult, ProofResult,
    AttestationCertificate, TargetConfig
)
from vajra_core.discovery.sast_engine import VajraSASTEngine
from vajra_core.discovery.fuzzer_engine import VajraFuzzer
from vajra_core.discovery.dast_sanitizer import VajraDASTCorrelator
from vajra_core.reasoning.reasoner import VajraCyberReasoner
from vajra_core.prover.verifier_harness import VajraVerifierHarness
from vajra_core.prover.crypto_attestor import SovereignCryptoAttestor

class VajraOrchestrator:
    def __init__(self, workspace_dir: str = r"C:\Users\Sejal Pandey\.gemini\antigravity\scratch\vajra_crs"):
        self.workspace_dir = workspace_dir
        self.sast = VajraSASTEngine()
        self.dast = VajraDASTCorrelator()
        self.prover = VajraVerifierHarness(workspace_dir)
        self.attestor = SovereignCryptoAttestor()
        self.targets = self._register_targets()

    def _register_targets(self) -> Dict[str, TargetConfig]:
        bms_dir = os.path.join(self.workspace_dir, "targets", "bms_gateway")
        radar_dir = os.path.join(self.workspace_dir, "targets", "radar_c2")
        uav_dir = os.path.join(self.workspace_dir, "targets", "uav_mesh")

        return {
            "bms_gateway": TargetConfig(
                name="bms_gateway",
                display_name="Tactical Battlefield Management System (BMS) Gateway",
                description="Tactical datalink packet router with heap buffer overflow & format string flaws.",
                language="C",
                source_dir=bms_dir,
                main_file=os.path.join(bms_dir, "bms_gateway.c"),
                compile_cmd="gcc -O0 -g bms_gateway.c -o bms_gateway.exe",
                binary_name=os.path.join(bms_dir, "bms_gateway.exe"),
                harness_script=os.path.join(bms_dir, "bms_test_harness.py"),
                fuzz_grammar="BMS"
            ),
            "radar_c2": TargetConfig(
                name="radar_c2",
                display_name="Air Defence Radar Track Fusion & IFF Controller",
                description="Real-time radar target tracker with stack buffer overflow in IFF decoder.",
                language="C",
                source_dir=radar_dir,
                main_file=os.path.join(radar_dir, "radar_telemetry.c"),
                compile_cmd="gcc -O0 -g radar_telemetry.c -o radar_telemetry.exe",
                binary_name=os.path.join(radar_dir, "radar_telemetry.exe"),
                harness_script=os.path.join(radar_dir, "radar_test_harness.py"),
                fuzz_grammar="RADAR"
            ),
            "uav_mesh": TargetConfig(
                name="uav_mesh",
                display_name="Swarm UAV Autonomous Mesh Telemetry Router",
                description="Python swarm drone coordination service with out-of-bounds telemetry slicing flaw.",
                language="Python",
                source_dir=uav_dir,
                main_file=os.path.join(uav_dir, "uav_mesh_router.py"),
                compile_cmd=None,
                binary_name=os.path.join(uav_dir, "uav_mesh_router.py"),
                harness_script=os.path.join(uav_dir, "uav_test_harness.py"),
                fuzz_grammar="UAV"
            )
        }

    def compile_target(self, target_name: str) -> bool:
        t = self.targets.get(target_name)
        if not t or not t.compile_cmd:
            return True
        print(f"[*] Compiling target `{target_name}` with: {t.compile_cmd}")
        for attempt in range(5):
            res = subprocess.run(t.compile_cmd, shell=True, cwd=t.source_dir, capture_output=True, text=True)
            if res.returncode == 0:
                return True
            time.sleep(0.4)
        print(f"[-] Compilation failed: {res.stderr}")
        return False

    def run_autonomous_pipeline(self, target_name: str, mode: str = "airgap",
                                fuzz_iters: int = 120, event_cb: Optional[Callable] = None) -> Dict[str, Any]:
        t = self.targets.get(target_name)
        if not t:
            raise ValueError(f"Target '{target_name}' not registered in matrix.")

        def emit(stage: str, msg: str, data: Any = None):
            if event_cb:
                event_cb({"stage": stage, "message": msg, "data": data, "timestamp": time.time()})
            print(f"[{stage.upper()}] {msg}")

        # -------------------------------------------------------------
        # STAGE 0: Build / Prepare Target Binary
        # -------------------------------------------------------------
        emit("INIT", f"Initializing Sovereign CRS Pipeline for {t.display_name}")
        self.compile_target(target_name)

        # -------------------------------------------------------------
        # STAGE 1: Multi-Modal Vulnerability Discovery (SAST + Fuzzing)
        # -------------------------------------------------------------
        emit("DISCOVERY", "Launching Static AST & Semantic Taint Analysis Engine...")
        sast_findings = self.sast.scan_file(target_name, t.main_file)
        emit("DISCOVERY", f"Static Analysis identified {len(sast_findings)} potential vulnerability sinks", [f.to_dict() for f in sast_findings])

        emit("DISCOVERY", f"Launching VajraFuzz Evolutionary Protocol Fuzzer ({t.fuzz_grammar} Grammar, {fuzz_iters} iters)...")
        fuzzer = VajraFuzzer(target_name, t.binary_name, t.fuzz_grammar)
        
        def fuzzer_tick(info):
            if event_cb and info.get("iteration", 0) % 25 == 0:
                event_cb({"stage": "FUZZING_TELEMETRY", "data": info})

        crashes = fuzzer.run_fuzzing_campaign(max_iterations=fuzz_iters, callback=fuzzer_tick)
        emit("DISCOVERY", f"Fuzzing campaign concluded: {fuzzer.total_executions} executions, {len(crashes)} unique crashes isolated", crashes)

        # -------------------------------------------------------------
        # STAGE 2: Triage & Correlation
        # -------------------------------------------------------------
        emit("TRIAGE", "Correlating dynamic crash vectors with static AST taint graphs...")
        correlated_findings = self.dast.correlate_findings(target_name, t.main_file, crashes)
        emit("TRIAGE", f"Correlated {len(correlated_findings)} actionable high-confidence vulnerability dossiers", [f.to_dict() for f in correlated_findings])

        if not correlated_findings:
            emit("ABORT", "No vulnerabilities detected in target.")
            return {"status": "NO_VULNS_FOUND"}

        # Select primary critical vulnerability to patch
        primary_finding = correlated_findings[0]
        emit("REASONING", f"Selected Primary Target: {primary_finding.title} ({primary_finding.cwe_id})")

        # -------------------------------------------------------------
        # STAGE 3: Neuro-Symbolic Cyber-Reasoning & Patch Synthesis
        # -------------------------------------------------------------
        emit("REASONING", f"Engaging Vajra Cyber-Reasoner ({mode.upper()} Mode)...")
        reasoner = VajraCyberReasoner(mode=mode)
        patch_result = reasoner.reason_and_patch(primary_finding)
        emit("REASONING", "Hardened source patch synthesized with MISRA-C safety constraints", patch_result.to_dict())

        # -------------------------------------------------------------
        # STAGE 4: Dual-Harness Provable Formal Verification
        # -------------------------------------------------------------
        emit("VERIFICATION", "Initiating Dual-Harness Verification & Invariant Proof Pipeline...")
        proof_result = self.prover.verify_patch(
            target_name=target_name,
            finding=primary_finding,
            patch=patch_result,
            compile_cmd=t.compile_cmd,
            binary_path=t.binary_name,
            harness_script=t.harness_script
        )
        emit("VERIFICATION", f"Dual-Harness Verification Result: OVERALL_PROVEN={proof_result.overall_proven} ({proof_result.verification_time_ms} ms)", proof_result.to_dict())

        # -------------------------------------------------------------
        # STAGE 5: Cryptographic Attestation & SBOM Sealing
        # -------------------------------------------------------------
        emit("ATTESTATION", "Signing Tamper-Proof Cryptographic Verification Certificate...")
        cert = self.attestor.issue_certificate(
            target_name=target_name,
            findings=correlated_findings,
            patch=patch_result,
            proof=proof_result
        )
        emit("ATTESTATION", f"Certificate Issued: {cert.cert_id} (Signed by Sovereign Root Key)", cert.to_dict())

        return {
            "status": "SUCCESS",
            "target": target_name,
            "findings": [f.to_dict() for f in correlated_findings],
            "patch": patch_result.to_dict(),
            "proof": proof_result.to_dict(),
            "certificate": cert.to_dict()
        }
