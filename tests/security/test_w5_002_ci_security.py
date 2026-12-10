"""Security contracts for the W5-002 trust and artifact boundaries."""

from __future__ import annotations

import re
from pathlib import Path

import pytest
from tools import w5_002_ci

ROOT = Path(__file__).resolve().parents[2]


def _contains_github_secret_authority(text: str) -> bool:
    expression = re.search(r"\$\{\{[^}]*\bsecrets\s*(?:\.|\[)", text)
    mapping = re.search(r"(?m)^[ \t]*secrets[ \t]*:", text)
    return expression is not None or mapping is not None


def test_untrusted_pr_workflow_has_zero_cloud_authority() -> None:
    text = (ROOT / ".github/workflows/ci.yml").read_text(encoding="utf-8")

    for forbidden in (
        "pull_request_target",
        "id-token: write",
        "configure-aws-credentials",
        "aws-access-key-id",
        "environment: sandbox",
    ):
        assert forbidden not in text
    assert not _contains_github_secret_authority(text)
    assert "permissions: {}" in text
    assert "contents: read" in text
    assert "cgr.dev/vayunetrix.com" not in text
    assert "setup-chainctl" not in text


def test_secret_authority_matcher_distinguishes_baseline_from_github_secrets() -> None:
    assert not _contains_github_secret_authority("detect-secrets scan --baseline .secrets.baseline")
    assert not _contains_github_secret_authority("# secrets: inherit")
    assert _contains_github_secret_authority("value: ${{ secrets.AWS_ACCESS_KEY_ID }}")
    assert _contains_github_secret_authority("value: ${{ secrets['AWS_SECRET_ACCESS_KEY'] }}")
    assert _contains_github_secret_authority("secrets: inherit")


def test_trusted_workflow_denies_wrong_identity_before_oidc() -> None:
    text = (ROOT / ".github/workflows/plan-sandbox.yml").read_text(encoding="utf-8")
    denial = text.index("Reject an unapproved repository, ref, source, or environment")
    oidc = text.index("Assume only the approved sandbox role through OIDC")

    assert denial < oidc
    assert "gprai/enterprize_ai_platform" in text
    assert "refs/heads/main" in text
    assert "role-duration-seconds: 900" in text
    assert "audience: sts.amazonaws.com" in text


def test_chainguard_pull_token_is_bounded_to_the_trusted_supply_chain_workflow() -> None:
    supply = (ROOT / ".github/workflows/security-scan.yml").read_text(encoding="utf-8")

    assert "permissions: {}" in supply
    assert "id-token: write" not in supply
    assert "github.event_name == 'workflow_dispatch'" in supply
    assert "github.ref == 'refs/heads/main'" in supply
    assert "github.repository == 'gprai/enterprize_ai_platform'" in supply
    assert "environment: sandbox" in supply
    assert "setup-chainctl" not in supply
    assert "CHAINGUARD_PULL_IDENTITY" not in supply
    assert supply.count("${{ secrets.CHAINGUARD_IDENTITY_ID }}") == 1
    assert supply.count("${{ secrets.CHAINGUARD_TOKEN }}") == 1
    assert '[[ -z "$CHAINGUARD_IDENTITY_ID" || -z "$CHAINGUARD_TOKEN" ]]' in supply
    assert "docker login cgr.dev" in supply
    assert "printf '%s' \"$CHAINGUARD_TOKEN\"" in supply
    assert '--username "$CHAINGUARD_IDENTITY_ID" --password-stdin' in supply
    assert "--password " not in supply
    assert "set -x" not in supply
    assert "DOCKER_CONFIG=$RUNNER_TEMP/w5-002-docker-config" in supply
    assert 'rm -rf -- "$DOCKER_CONFIG"' in supply
    assert 'test ! -e "$DOCKER_CONFIG"' in supply


def test_supply_chain_scanner_installation_is_pinned_and_hash_verified() -> None:
    supply = (ROOT / ".github/workflows/security-scan.yml").read_text(encoding="utf-8")
    installer = supply.split("Install exact hash-verified security tools", maxsplit=1)[1]
    installer = installer.split("Verify immutable local security-tool identities", maxsplit=1)[0]

    assert installer.count("curl --fail --silent --show-error --location") == 3
    assert installer.count("--proto '=https' --tlsv1.2") == 3
    assert installer.count("sha256sum --check --strict") == 3
    assert 'tar -xzf "$SUPPLY_CHAIN_DOWNLOADS/trivy.tar.gz"' in installer
    assert 'tar -xzf "$SUPPLY_CHAIN_DOWNLOADS/grype.tar.gz"' in installer
    assert 'tar -xzf "$SUPPLY_CHAIN_DOWNLOADS/syft.tar.gz"' in installer
    assert 'echo "$SUPPLY_CHAIN_TOOLS_DIR" >> "$GITHUB_PATH"' in installer
    for prohibited in ("sudo", "latest", "curl |", "curl -sL |", "wget |"):
        assert prohibited not in installer


def test_supply_chain_scanner_version_checks_are_exact_and_whitespace_safe() -> None:
    supply = (ROOT / ".github/workflows/security-scan.yml").read_text(encoding="utf-8")
    version_gate = supply.split("Verify immutable local security-tool identities", maxsplit=1)[1]
    version_gate = version_gate.split("Build one Linux AMD64 OCI archive", maxsplit=1)[0]

    assert version_gate.count('awk \'$1 == "Version:" && $2 ==') == 3
    assert version_gate.count("{ found=1 } END { exit !found }") == 3
    assert "grep -F" not in version_gate


def test_qualified_images_are_immutable_and_exact() -> None:
    supply = (ROOT / ".github/workflows/security-scan.yml").read_text(encoding="utf-8")
    dockerfile = (ROOT / "docker/application.Dockerfile").read_text(encoding="utf-8")

    for reference in (w5_002_ci.BUILDER_IMAGE, w5_002_ci.RUNTIME_IMAGE):
        assert reference in supply
        assert reference in dockerfile
        assert reference.count("@sha256:") == 1


def test_zero_critical_gate_covers_both_bases_and_composed_image() -> None:
    supply = (ROOT / ".github/workflows/security-scan.yml").read_text(encoding="utf-8")

    assert supply.count("--severity CRITICAL --exit-code 1") >= 2
    assert supply.count("--fail-on critical") >= 3
    assert "reconcile-supply-chain" in supply
    assert "trivy-base-builder.json" in supply
    assert "trivy-base-runtime.json" in supply
    assert "grype-base-builder.json" in supply
    assert "grype-base-runtime.json" in supply
    for prohibited in ("--ignorefile", "--ignore-policy", "--only-fixed", "--exclude-wont-fix"):
        assert prohibited not in supply


def test_runtime_image_is_non_root_shell_free_and_package_manager_free() -> None:
    dockerfile = (ROOT / "docker/application.Dockerfile").read_text(encoding="utf-8")
    runtime = dockerfile.split(f"FROM {w5_002_ci.RUNTIME_IMAGE}", maxsplit=1)[1]

    assert "USER 65532:65532" in runtime
    assert 'ENTRYPOINT ["/venv/bin/python"' in runtime
    assert "RUN " not in runtime
    assert "/bin/sh" not in runtime
    assert "apk " not in runtime
    assert "apt-get" not in runtime


def test_replacement_bases_do_not_inherit_previous_scan_qualification() -> None:
    config = w5_002_ci.load_json(ROOT / "configs/ci/w5-002.json")
    w5_002_ci.validate_config(config)
    qualification = config["base_qualification"]

    assert qualification["vulnerability_free_claim"] is False
    assert qualification["status"] == "REQUIRES_FRESH_SCAN"
    assert qualification["accepted_findings"] == []
    for role in ("builder", "runtime"):
        assert qualification[role] == {
            "grype_critical": None,
            "trivy_critical": None,
            "trivy_purl_skips": None,
        }


def test_artifact_uploads_are_exact_bounded_and_exclude_raw_outputs() -> None:
    plan = (ROOT / ".github/workflows/plan-sandbox.yml").read_text(encoding="utf-8")
    supply = (ROOT / ".github/workflows/security-scan.yml").read_text(encoding="utf-8")

    assert "reports/w5-002/terraform-plan-summary.json" in plan
    assert "w5-002-sandbox.tfplan" not in plan.split("Upload only the redacted plan summary")[-1]
    upload = supply.split("Upload only the bounded allowlisted v2 reports", maxsplit=1)[1]
    assert "w5-002-py313-candidate.oci" not in upload
    assert "w5-002-py313-oci-layout" not in upload
    assert "w5-002-py313-raw" not in upload
    assert "trivy-base-builder.json" not in upload
    assert "trivy-base-runtime.json" not in upload
    assert "grype-base-builder.json" not in upload
    assert "grype-base-runtime.json" not in upload
    assert plan.count("retention-days: 7") == 1
    assert supply.count("retention-days: 7") == 2


def test_secret_shaped_runtime_fragments_are_rejected_and_not_echoed() -> None:
    field = "session" + "_token"
    value = "test-fragment-" + "never-print"
    with pytest.raises(w5_002_ci.ContractError) as raised:
        w5_002_ci.assert_content_safe({field: value})
    assert value not in str(raised.value)


def test_symlink_output_is_rejected(tmp_path: Path) -> None:
    target = tmp_path / "target.json"
    target.write_text("{}\n", encoding="utf-8")
    link = tmp_path / "link.json"
    try:
        link.symlink_to(target)
    except OSError:
        pytest.skip("symlink creation is unavailable to this owner-controlled test process")
    with pytest.raises(w5_002_ci.ContractError, match="symlink"):
        w5_002_ci.write_json(link, {})


def test_normalization_policy_cannot_suppress_vulnerabilities() -> None:
    config = w5_002_ci.load_json(ROOT / "configs/ci/w5-002.json")
    remediation = config["remediation"]
    assert remediation["purl"]["normalization_reason_required"] is True
    assert remediation["scanner_reconciliation"]["disagreement_status"] == "INDETERMINATE"
    assert config["security"]["vulnerability_free_claim"] is False
