#!/usr/bin/env python3
"""
Deterministic Trivy JSON triage filter.
Extracts Critical/High vulnerabilities that have an upstream fixed version
and emits a deduplicated, GitOps-ready remediation plan.
"""

import argparse
import json
import sys
from pathlib import Path

SEVERITY_RANK = {"CRITICAL": 1, "HIGH": 2, "MEDIUM": 3, "LOW": 4}

def filter_trivy_report(report: dict, min_severities: set[str]) -> list[dict]:
    seen: set[tuple[str, str, str]] = set()
    actionable: list[dict] = []

    for result in report.get("Results", []):
        target = result.get("Target", "unknown")
        for vuln in result.get("Vulnerabilities") or []:
            sev = vuln.get("Severity", "UNKNOWN").upper()
            fixed = (vuln.get("FixedVersion") or "").strip()
            if sev not in min_severities or not fixed:
                continue

            cve_id = vuln.get("VulnerabilityID", "")
            pkg_name = vuln.get("PkgName", "")
            key = (cve_id, pkg_name, target)
            if key in seen:
                continue
            seen.add(key)

            actionable.append({
                "cve": cve_id,
                "severity": sev,
                "package": pkg_name,
                "installed_version": vuln.get("InstalledVersion", ""),
                "fixed_version": fixed,
                "target": target,
                "title": vuln.get("Title", ""),
            })

    actionable.sort(key=lambda item: (SEVERITY_RANK.get(item["severity"], 99), item["cve"], item["package"]))
    return actionable

def main() -> int:
    parser = argparse.ArgumentParser(description="Filter actionable Critical/High CVEs from Trivy JSON.")
    parser.add_argument("input_json", type=Path, help="Path to Trivy JSON report")
    parser.add_argument("output_json", type=Path, help="Path to write filtered remediation JSON")
    args = parser.parse_args()

    if not args.input_json.is_file():
        print(f"error: input report not found: {args.input_json}", file=sys.stderr)
        return 1

    raw_report = json.loads(args.input_json.read_text(encoding="utf-8"))
    findings = filter_trivy_report(raw_report, {"CRITICAL", "HIGH"})

    summary = {
        "total_actionable": len(findings),
        "critical_count": sum(1 for f in findings if f["severity"] == "CRITICAL"),
        "high_count": sum(1 for f in findings if f["severity"] == "HIGH"),
        "remediations": findings,
    }

    args.output_json.parent.mkdir(parents=True, exist_ok=True)
    args.output_json.write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
    print(f"[triage] wrote {len(findings)} actionable findings to {args.output_json}")
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
