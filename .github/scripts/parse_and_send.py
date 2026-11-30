#!/usr/bin/env python3
"""
=============================================================================
DevSecOps Vulnerability Management Portal - Scanner Normalization Script
=============================================================================
This script parses scan outputs from Semgrep (SAST), Trivy (SCA), and Custom 
Secret Scanners, normalizes them into a unified schema, and POSTs the payload 
to the DevSecOps Portal /api/v1/ingest endpoint.
"""

import os
import sys
import json
import argparse
import urllib.request
import urllib.error

def normalize_severity(severity: str) -> str:
    """Map tool-specific severity strings to normalized portal severity levels."""
    sev = str(severity).upper()
    if sev in ["CRITICAL", "HIGH", "MEDIUM", "LOW"]:
        return sev
    elif sev in ["ERROR", "FATAL"]:
        return "CRITICAL"
    elif sev in ["WARN", "WARNING"]:
        return "HIGH"
    elif sev in ["NOTE", "INFO"]:
        return "LOW"
    return "MEDIUM"

def parse_semgrep(filepath: str) -> list:
    """Parse Semgrep SAST JSON results."""
    findings = []
    if not os.path.exists(filepath):
        return findings

    try:
        with open(filepath, 'r', encoding='utf-8') as f:
            data = json.load(f)

        results = data.get("results", [])
        for item in results:
            extra = item.get("extra", {})
            findings.append({
                "rule_id": item.get("check_id", "semgrep.unknown"),
                "title": extra.get("message", "Semgrep Finding").split("\n")[0][:250],
                "description": extra.get("message", "No description provided"),
                "severity": normalize_severity(extra.get("severity", "MEDIUM")),
                "tool": "SEMGREP",
                "file_path": item.get("path", "unknown"),
                "line_number": item.get("start", {}).get("line", 0),
                "code_snippet": extra.get("lines", "").strip()[:500],
                "cve_id": None
            })
    except Exception as e:
        print(f"[!] Warning: Failed to parse Semgrep JSON ({filepath}): {e}")

    return findings

def parse_trivy(filepath: str) -> list:
    """Parse Trivy SCA / Dependency JSON results."""
    findings = []
    if not os.path.exists(filepath):
        return findings

    try:
        with open(filepath, 'r', encoding='utf-8') as f:
            data = json.load(f)

        results = data.get("Results", [])
        for res in results:
            target_file = res.get("Target", "package-lock.json")
            vulns = res.get("Vulnerabilities", [])
            for v in vulns:
                cve = v.get("VulnerabilityID", "N/A")
                pkg_name = v.get("PkgName", "Unknown Package")
                installed_ver = v.get("InstalledVersion", "")

                findings.append({
                    "rule_id": cve,
                    "title": f"Vulnerable Dependency: {pkg_name} ({cve})",
                    "description": v.get("Description", f"Vulnerability {cve} detected in {pkg_name}"),
                    "severity": normalize_severity(v.get("Severity", "HIGH")),
                    "tool": "TRIVY",
                    "file_path": target_file,
                    "line_number": 1,
                    "code_snippet": f'"{pkg_name}": "{installed_ver}"',
                    "cve_id": cve if cve.startswith("CVE") else None
                })
    except Exception as e:
        print(f"[!] Warning: Failed to parse Trivy JSON ({filepath}): {e}")

    return findings

def parse_custom(filepath: str) -> list:
    """Parse Custom Secret Scanner JSON results."""
    if not os.path.exists(filepath):
        return []
    try:
        with open(filepath, 'r', encoding='utf-8') as f:
            return json.load(f)
    except Exception as e:
        print(f"[!] Warning: Failed to parse Custom Scan JSON ({filepath}): {e}")
        return []

def main():
    parser = argparse.ArgumentParser(description="Normalize Security Scans & Send to Portal")
    parser.add_argument("--semgrep", help="Path to semgrep.json", default=None)
    parser.add_argument("--trivy", help="Path to trivy.json", default=None)
    parser.add_argument("--custom", help="Path to custom_scan.json", default=None)
    parser.add_argument("--repo", help="Repository name", required=True)
    parser.add_argument("--branch", help="Repository target branch", default="main")
    parser.add_argument("--url", help="Portal Ingestion URL", required=True)
    parser.add_argument("--token", help="Pipeline Ingestion Bearer Secret Token", required=True)

    args = parser.parse_args()

    all_findings = []

    if args.semgrep:
        semgrep_findings = parse_semgrep(args.semgrep)
        print(f"[+] Loaded {len(semgrep_findings)} Semgrep findings.")
        all_findings.extend(semgrep_findings)

    if args.trivy:
        trivy_findings = parse_trivy(args.trivy)
        print(f"[+] Loaded {len(trivy_findings)} Trivy findings.")
        all_findings.extend(trivy_findings)

    if args.custom:
        custom_findings = parse_custom(args.custom)
        print(f"[+] Loaded {len(custom_findings)} Custom Secret Scanner findings.")
        all_findings.extend(custom_findings)

    payload = {
        "repository": args.repo,
        "branch": args.branch,
        "findings": all_findings
    }

    print(f"\n[->] Sending payload with {len(all_findings)} total findings to {args.url}...")

    json_bytes = json.dumps(payload).encode('utf-8')
    req = urllib.request.Request(args.url, data=json_bytes, headers={
        "Content-Type": "application/json",
        "Authorization": f"Bearer {args.token}"
    }, method="POST")

    try:
        with urllib.request.urlopen(req) as response:
            resp_body = response.read().decode('utf-8')
            print(f"[+] Ingestion successful! Server response: {resp_body}")
    except urllib.error.HTTPError as e:
        print(f"[X] HTTP Error during ingestion: {e.code} - {e.read().decode('utf-8')}")
        sys.exit(1)
    except urllib.error.URLError as e:
        print(f"[X] Connection Error during ingestion: {e.reason}")
        sys.exit(1)

if __name__ == "__main__":
    main()
