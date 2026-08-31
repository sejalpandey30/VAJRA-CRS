#!/usr/bin/env python3
"""
VAJRA-CRS Command-Line Interface
Sovereign Cyber-Reasoning & Cyber-Immunity Fabric
"""

import sys, os, argparse, json, time
from vajra_core.orchestrator import VajraOrchestrator

BANNER = r"""
================================================================================
  __      __     _ _____             _____ _____   _____ 
  \ \    / /\   | |  __ \   /\      / ____|  __ \ / ____|
   \ \  / /  \  | | |__) | /  \    | |    | |__) | (___  
    \ \/ / /\ \ | |  _  / / /\ \   | |    |  _  / \___ \ 
     \  / ____ \| | | \ \/ ____ \  | |____| | \ \ ____) |
      \/_/    \_\_|_|  \_\_/    \_\  \_____|_|  \_\_____/ 
   SOVEREIGN AUTONOMOUS CYBER-REASONING SYSTEM (AI KAVACH)
================================================================================
"""

def print_banner():
    print(BANNER)

def main():
    parser = argparse.ArgumentParser(description="VAJRA-CRS Sovereign Cyber-Reasoning System")
    parser.add_argument("command", choices=["scan", "fuzz", "auto", "targets", "dashboard"], help="Action to execute")
    parser.add_argument("--target", default="bms_gateway", choices=["bms_gateway", "radar_c2", "uav_mesh"], help="Target system")
    parser.add_argument("--mode", default="airgap", choices=["airgap", "hybrid"], help="Reasoning mode")
    parser.add_argument("--iters", type=int, default=100, help="Fuzzing iterations")
    parser.add_argument("--port", type=int, default=8000, help="Dashboard port")
    args = parser.parse_args()

    print_banner()
    orch = VajraOrchestrator()

    if args.command == "targets":
        print("[*] Registered Indian Armed Forces Defence Target Profiles:\n")
        for k, t in orch.targets.items():
            print(f"  • Target ID:    {k}")
            print(f"    Name:         {t.display_name}")
            print(f"    Language:     {t.language}")
            print(f"    Description:  {t.description}")
            print(f"    Main File:    {t.main_file}\n")
        return

    elif args.command == "scan":
        t = orch.targets.get(args.target)
        print(f"[*] Running Static AST & Taint Scan against `{args.target}`...")
        findings = orch.sast.scan_file(args.target, t.main_file)
        print(f"[+] Found {len(findings)} vulnerability findings:\n")
        for idx, f in enumerate(findings, 1):
            print(f"  [{idx}] {f.title} ({f.cwe_id})")
            print(f"      Severity: {f.severity.value} | Line: {f.line_number}")
            print(f"      Desc:     {f.description}")
            print(f"      Strategy: {f.remediation_strategy}\n")

    elif args.command == "fuzz":
        t = orch.targets.get(args.target)
        orch.compile_target(args.target)
        print(f"[*] Starting VajraFuzz Evolutionary Fuzzing on `{args.target}` ({args.iters} iterations)...")
        from vajra_core.discovery.fuzzer_engine import VajraFuzzer
        fuzzer = VajraFuzzer(args.target, t.binary_name, t.fuzz_grammar)
        crashes = fuzzer.run_fuzzing_campaign(max_iterations=args.iters)
        print(f"\n[+] Total Executions: {fuzzer.total_executions} | Crashes Isolated: {len(crashes)}")
        for idx, c in enumerate(crashes, 1):
            print(f"  [Crash {idx}] Iteration {c['iteration']} | ReturnCode: {c['returncode']}")
            print(f"      Payload Hex: {c['payload_hex'][:64]}...")

    elif args.command == "auto":
        print(f"[*] Initiating Full Autonomous CRS Pipeline on `{args.target}` (Mode: {args.mode.upper()})...\n")
        res = orch.run_autonomous_pipeline(args.target, mode=args.mode, fuzz_iters=args.iters)
        
        print("\n" + "="*80)
        print("                 VAJRA-CRS MISSION ATTESTATION SUMMARY")
        print("="*80)
        proof = res["proof"]
        cert = res["certificate"]
        print(f"  Target:                  {res['target']}")
        print(f"  Vulnerabilities Fixed:   {len(res['findings'])}")
        print(f"  Baseline PoC Validated:  {proof['baseline_poc_verified']}")
        print(f"  Patch Applied Cleanly:   {proof['patch_applied_cleanly']}")
        print(f"  Recompile Clean:         {proof['recompile_clean']}")
        print(f"  PoC Neutralized:         {proof['poc_eliminated']}")
        print(f"  100% Operational Tests:  {proof['regression_passed']}")
        print(f"  OVERALL PROVEN:          {proof['overall_proven']}")
        print(f"  Verification Latency:    {proof['verification_time_ms']} ms")
        print(f"  Certificate ID:          {cert['cert_id']}")
        print(f"  Cryptographic Sig:       {cert['signature_ed25519'][:32]}...")
        print("="*80 + "\n")

    elif args.command == "dashboard":
        print(f"[*] Launching Tactical Cyber Operations Dashboard on port {args.port}...")
        from server.api_server import start_server
        start_server(port=args.port)

if __name__ == "__main__":
    main()
