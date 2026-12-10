from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest
import yaml
from tools import supply_chain_diagnostics as diagnostics
from tools import w5_002_ci as ci

from tests.unit.test_w5_002_ci import _image_identity, _source_identity

SOURCE = "a" * 40
DATABASES = {"trivy": "sha256:" + "b" * 64, "grype": "sha256:" + "c" * 64}


def grype_match(severity: str = "Critical") -> dict[str, Any]:
    return {
        "artifact": {
            "name": "libexample",
            "version": "1.0-r0",
            "type": "apk",
            "locations": [{"path": "DO_NOT_EXPORT_PATH"}],
        },
        "vulnerability": {
            "id": "CVE-2026-99999",
            "severity": severity,
            "description": "DO_NOT_EXPORT_DESCRIPTION",
            "fix": {"state": "fixed", "versions": ["1.0-r1"]},
        },
        "matchDetails": [{"searchedBy": "DO_NOT_EXPORT_DETAILS"}],
    }


@pytest.fixture
def inputs(tmp_path: Path) -> tuple[Path, Path]:
    identity = _image_identity()
    identity["source_identity"] = _source_identity(SOURCE)
    path = tmp_path / "image-identity.json"
    ci.write_json(path, identity)
    return tmp_path, path


def test_partial_failure_preserves_critical_details_and_no_release_claim(
    inputs: tuple[Path, Path],
) -> None:
    root, identity = inputs
    ci.write_json(root / "trivy-base-builder.json", {"Results": [{"Vulnerabilities": []}]})
    ci.write_json(
        root / "grype-base-builder.json", {"matches": [grype_match(), grype_match("High")]}
    )
    result = diagnostics.report(root, identity, SOURCE, "123", "2", DATABASES)
    assert result["classification"] == "FAIL" and result["release_eligible"] is False
    assert result["scans"][0]["status"] == "NO_CRITICAL_REPORTED"
    builder = result["scans"][1]
    assert builder["status"] == "CRITICAL_REPORTED" and builder["critical_count"] == 1
    assert builder["image"] == ci.BUILDER_IMAGE
    assert builder["database_identity"] == DATABASES["grype"]
    assert builder["findings"][0]["vulnerability_id"] == "CVE-2026-99999"
    assert builder["findings"][0]["fixed_versions"] == ["1.0-r1"]
    assert all(s["status"] == "NOT_RUN" for s in result["scans"][2:])
    assert all(s["coverage"] == "INDETERMINATE" for s in result["scans"])
    assert "DO_NOT_EXPORT" not in json.dumps(result)


@pytest.mark.parametrize("raw", ["", "{", "[]", '{"matches":null}', '{"matches":[{}]}'])
def test_malformed_reports_are_unavailable_not_clean(inputs: tuple[Path, Path], raw: str) -> None:
    root, identity = inputs
    (root / "grype-base-builder.json").write_text(raw)
    result = diagnostics.report(root, identity, SOURCE, "123", "2", DATABASES)
    assert result["scans"][1]["status"] == "REPORT_UNAVAILABLE_OR_INVALID"
    assert result["scans"][1]["critical_count"] is None


def test_missing_and_oversized_reports_are_not_passes(
    inputs: tuple[Path, Path], monkeypatch: pytest.MonkeyPatch
) -> None:
    root, identity = inputs
    (root / "grype-base-builder.json").write_bytes(b"x" * 50000)
    monkeypatch.setattr(ci, "MAXIMUM_FILE_BYTES", 10000)
    result = diagnostics.report(root, identity, SOURCE, "123", "2", DATABASES)
    assert result["scans"][0]["status"] == "NOT_RUN"
    assert result["scans"][1]["status"] == "REPORT_UNAVAILABLE_OR_INVALID"


def test_trivy_critical_and_bounded_fields() -> None:
    count, findings = diagnostics.critical_findings(
        {
            "Results": [
                {
                    "Vulnerabilities": [
                        {
                            "Severity": "CRITICAL",
                            "VulnerabilityID": "CVE-2026-99999",
                            "PkgName": "libexample",
                            "InstalledVersion": "1.0-r0",
                            "FixedVersion": "1.0-r1, 1.1-r0",
                        }
                    ]
                }
            ]
        },
        "trivy",
    )
    assert count == 1 and findings[0]["fixed_versions"] == ["1.0-r1", "1.1-r0"]
    assert diagnostics.safe_label("\n::error::arbitrary log text") is None
    assert diagnostics.safe_label("x" * 193) is None
    assert diagnostics.safe_label("https://example.invalid?secret=value") is None


def test_critical_inventory_truncation_is_explicit(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(diagnostics, "MAX_FINDINGS", 1)
    count, findings = diagnostics.critical_findings(
        {"matches": [grype_match(), grype_match()]}, "grype"
    )
    assert count == 2 and len(findings) == 1


def test_source_mismatch_rejected(inputs: tuple[Path, Path]) -> None:
    with pytest.raises(ValueError, match="source identity mismatch"):
        diagnostics.report(*inputs, "d" * 40, "123", "2", DATABASES)


def test_workflow_preserves_failure_before_cleanup_without_weakening_gate() -> None:
    root = Path(__file__).resolve().parents[2]
    workflow = yaml.safe_load((root / ".github/workflows/security-scan.yml").read_text())
    steps = workflow["jobs"]["candidate"]["steps"]
    scan = next(s for s in steps if s.get("id") == "scans")
    diagnostic = next(s for s in steps if s.get("id") == "failure_diagnostics")
    upload = next(s for s in steps if s["name"] == "Upload bounded failure diagnostics")
    cleanup = next(
        s for s in steps if s["name"] == "Remove only migration-created runtime resources"
    )
    assert steps.index(scan) < steps.index(diagnostic) < steps.index(upload) < steps.index(cleanup)
    assert scan["run"].count("--fail-on critical") == 3
    assert scan["run"].count("--severity CRITICAL --exit-code 1") == 2
    assert "continue-on-error" not in scan and "|| true" not in scan["run"]
    assert diagnostic["if"] == "${{ failure() && steps.scans.outcome == 'failure' }}"
    assert upload["if"] == "${{ failure() && steps.failure_diagnostics.outcome == 'success' }}"
    assert upload["with"]["path"] == "${{ runner.temp }}/supply-chain-failure.json"
    assert upload["with"]["retention-days"] == 7
    assert cleanup["if"] == "always()"
