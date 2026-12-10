"""Bounded failure evidence; never changes scanner exit codes or release eligibility."""

from __future__ import annotations

import argparse
import hashlib
import re
from pathlib import Path
from typing import Any

from tools import w5_002_ci as ci

MAX_FINDINGS = 1000
MAX_OUTPUT_BYTES = 2_000_000
SCANS = (
    ("trivy-base-builder", "trivy", "builder"),
    ("grype-base-builder", "grype", "builder"),
    ("trivy-base-runtime", "trivy", "runtime"),
    ("grype-base-runtime", "grype", "runtime"),
    ("trivy-image", "trivy", "application"),
    ("grype-image", "grype", "application"),
)


def safe_label(value: Any) -> str | None:
    """Only bounded identifier/version text, never arbitrary scanner descriptions."""
    if not isinstance(value, str) or not re.fullmatch(
        r"[A-Za-z0-9][A-Za-z0-9._:+~@/=-]{0,191}", value
    ):
        return None
    try:
        ci.assert_content_safe(value)
    except ci.ContractError:
        return None
    return value


def critical_findings(raw: Any, scanner: str) -> tuple[int, list[dict[str, Any]]]:
    if not isinstance(raw, dict):
        raise ValueError("report shape")
    if scanner == "grype":
        rows = raw["matches"]
    else:
        results = raw["Results"]
        if not isinstance(results, list):
            raise ValueError("report shape")
        rows = []
        for result in results:
            vulnerabilities = result.get("Vulnerabilities") or []
            if not isinstance(vulnerabilities, list):
                raise ValueError("report shape")
            rows.extend(vulnerabilities)
    if not isinstance(rows, list):
        raise ValueError("report shape")
    findings: list[dict[str, Any]] = []
    count = 0
    for row in rows:
        vulnerability = row["vulnerability"] if scanner == "grype" else row
        severity = vulnerability.get("severity" if scanner == "grype" else "Severity")
        if not isinstance(severity, str):
            raise ValueError("severity missing")
        if severity.casefold() != "critical":
            continue
        count += 1
        if len(findings) >= MAX_FINDINGS:
            continue
        if scanner == "grype":
            package = row["artifact"]
            fix = vulnerability.get("fix") or {}
            versions = fix.get("versions") or []
            fields = {
                "vulnerability_id": vulnerability.get("id"),
                "package": package.get("name"),
                "installed_version": package.get("version"),
                "package_type": package.get("type"),
                "fix_state": fix.get("state"),
            }
        else:
            versions = (row.get("FixedVersion") or "").split(",")
            fields = {
                "vulnerability_id": row.get("VulnerabilityID"),
                "package": row.get("PkgName"),
                "installed_version": row.get("InstalledVersion"),
                "package_type": None,
                "fix_state": None,
            }
        if not isinstance(versions, list):
            raise ValueError("fix versions shape")
        findings.append(
            {
                **{key: safe_label(value) for key, value in fields.items()},
                "severity": "Critical",
                "fixed_versions": [
                    safe_label(v.strip()) if isinstance(v, str) else None for v in versions[:20]
                ],
                "fixed_versions_truncated": len(versions) > 20,
            }
        )
    return count, findings


def report(
    raw_dir: Path,
    identity_path: Path,
    source_commit: str,
    run_id: str,
    run_attempt: str,
    databases: dict[str, str],
) -> dict[str, Any]:
    if not re.fullmatch(r"[0-9a-f]{40}", source_commit):
        raise ValueError("source identity")
    if any(not re.fullmatch(r"[0-9]{1,20}", v) for v in (run_id, run_attempt)):
        raise ValueError("run identity")
    if set(databases) != {"trivy", "grype"} or any(
        not re.fullmatch(r"sha256:[0-9a-f]{64}", v) for v in databases.values()
    ):
        raise ValueError("database identity")
    identity: Any = ci.validate_image_identity(ci.load_json(identity_path))
    if identity["source_identity"]["source_commit"] != source_commit:
        raise ValueError("source identity mismatch")
    images = {
        "builder": ci.BUILDER_IMAGE,
        "runtime": ci.RUNTIME_IMAGE,
        "application": identity["application_image"]["manifest_digest"],
    }
    scans = []
    for name, scanner, target in SCANS:
        path = raw_dir / (name + ".json")
        row: dict[str, Any] = {
            "scan": name,
            "scanner_version": ci.EXPECTED_TOOL_VERSIONS[scanner],
            "image": images[target],
            "database_identity": databases[scanner],
            "status": "NOT_RUN",
            "critical_count": None,
            "findings": [],
            "coverage": "INDETERMINATE",
            "truncated": False,
        }
        if path.exists():
            try:
                if path.is_symlink() or path.stat().st_size > ci.MAXIMUM_FILE_BYTES:
                    raise ValueError("unsafe report")
                raw = path.read_bytes()
                row["raw_report_sha256"] = hashlib.sha256(raw).hexdigest()
                count, findings = critical_findings(ci.load_json(path), scanner)
                row.update(
                    status="CRITICAL_REPORTED" if count else "NO_CRITICAL_REPORTED",
                    critical_count=count,
                    findings=findings,
                    truncated=count > MAX_FINDINGS,
                )
            except (ci.ContractError, OSError, ValueError, KeyError, TypeError, AttributeError):
                row["status"] = "REPORT_UNAVAILABLE_OR_INVALID"
        scans.append(row)
    value = {
        "schema_version": "enterprise-ai.supply-chain-failure.v1",
        "classification": "FAIL",
        "release_eligible": False,
        "source_commit": source_commit,
        "run_id": run_id,
        "run_attempt": run_attempt,
        "coverage_note": (
            "Skipped packages and scanner disagreements require separate reconciliation."
        ),
        "raw_reports_retained": False,
        "scans": scans,
    }
    ci.assert_content_safe(value)
    if len(ci.canonical_json(value).encode()) > MAX_OUTPUT_BYTES:
        raise ValueError("diagnostic size limit")
    return value


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    for option in ("raw-dir", "image-identity", "output"):
        parser.add_argument("--" + option, type=Path, required=True)
    for option in ("source-commit", "run-id", "run-attempt", "trivy-db", "grype-db"):
        parser.add_argument("--" + option, required=True)
    args = parser.parse_args()
    try:
        value = report(
            args.raw_dir,
            args.image_identity,
            args.source_commit,
            args.run_id,
            args.run_attempt,
            {"trivy": args.trivy_db, "grype": args.grype_db},
        )
        ci.write_json(args.output, value)
    except (ci.ContractError, OSError, ValueError, KeyError, TypeError):
        print("FAILURE_DIAGNOSTICS_UNAVAILABLE; original scan failure remains blocking")
        return 1
    print("FAILURE_DIAGNOSTICS_WRITTEN; release remains blocked")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
