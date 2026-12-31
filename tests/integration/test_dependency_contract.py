"""Contract tests for runtime and development dependency separation."""

from __future__ import annotations

import re
from pathlib import Path

import yaml
from tools import w5_002_ci

REPOSITORY_ROOT = Path(__file__).resolve().parents[2]
RUNTIME_REQUIREMENTS = REPOSITORY_ROOT / "requirements.txt"
DEVELOPMENT_REQUIREMENTS = REPOSITORY_ROOT / "requirements-dev.txt"
CHECKOV_REQUIREMENTS = REPOSITORY_ROOT / "requirements-checkov.txt"
RUNTIME_LOCK = REPOSITORY_ROOT / "requirements-runtime.lock"
CI_LOCK = REPOSITORY_ROOT / "requirements-ci.lock"
CHECKOV_LOCK = REPOSITORY_ROOT / "requirements-checkov.lock"
MAKEFILE = REPOSITORY_ROOT / "Makefile"
CHECKOV_CONFIG = REPOSITORY_ROOT / ".checkov.yml"
OPA_POLICY = REPOSITORY_ROOT / "policies/opa/terraform_plan.rego"
OPA_EXCEPTIONS = REPOSITORY_ROOT / "policies/opa/exceptions.json"

EXPECTED_RUNTIME_PACKAGES = {
    "boto3",
    "botocore",
    "fastapi",
    "langchain",
    "langgraph",
    "opensearch-py",
    "opentelemetry-api",
    "opentelemetry-exporter-otlp-proto-grpc",
    "opentelemetry-sdk",
    "presidio-analyzer",
    "presidio-anonymizer",
    "pypdf",
    "pydantic",
    "pydantic-settings",
    "pyyaml",
    "qdrant-client",
    "sentence-transformers",
    "tokenizers",
    "torch",
    "uvicorn",
}
EXPECTED_DEVELOPMENT_PACKAGES = {
    "deepeval",
    "detect-secrets",
    "httpx",
    "moto",
    "mypy",
    "pre-commit",
    "pytest",
    "ragas",
    "ruff",
    "testcontainers",
}
EXPECTED_CHECKOV_PACKAGES = {"checkov"}
EXACT_DEVELOPMENT_REQUIREMENTS = {
    "detect-secrets==1.5.0",
    "pre-commit==4.6.2",
}
EXACT_CHECKOV_REQUIREMENTS = {"checkov==3.3.16"}
MINIMUM_CERTIFI_VERSION = "2026.10.19"


def requirement_lines(path: Path) -> list[str]:
    return [
        line.strip()
        for line in path.read_text(encoding="utf-8").splitlines()
        if line.strip() and not line.lstrip().startswith("#")
    ]


def package_name(requirement: str) -> str:
    return re.split(r"[<>=!~\[]", requirement, maxsplit=1)[0].casefold()


def test_runtime_and_development_packages_are_separated() -> None:
    runtime_lines = requirement_lines(RUNTIME_REQUIREMENTS)
    development_lines = requirement_lines(DEVELOPMENT_REQUIREMENTS)
    development_specs = [line for line in development_lines if not line.startswith("-r ")]
    checkov_lines = requirement_lines(CHECKOV_REQUIREMENTS)

    assert {package_name(line) for line in runtime_lines} == EXPECTED_RUNTIME_PACKAGES
    assert {package_name(line) for line in development_specs} == EXPECTED_DEVELOPMENT_PACKAGES
    assert {package_name(line) for line in checkov_lines} == EXPECTED_CHECKOV_PACKAGES
    assert development_lines[0] == "-r requirements.txt"
    assert EXPECTED_RUNTIME_PACKAGES.isdisjoint(EXPECTED_DEVELOPMENT_PACKAGES)
    assert EXPECTED_RUNTIME_PACKAGES.isdisjoint(EXPECTED_CHECKOV_PACKAGES)
    assert EXPECTED_DEVELOPMENT_PACKAGES.isdisjoint(EXPECTED_CHECKOV_PACKAGES)


def test_every_direct_package_is_bounded_or_an_approved_exact_pin() -> None:
    development_specs = [
        line for line in requirement_lines(DEVELOPMENT_REQUIREMENTS) if not line.startswith("-r ")
    ]
    exact_development_specs = {
        requirement for requirement in development_specs if "==" in requirement
    }
    checkov_specs = set(requirement_lines(CHECKOV_REQUIREMENTS))
    bounded_specs = requirement_lines(RUNTIME_REQUIREMENTS) + [
        requirement
        for requirement in development_specs
        if requirement not in EXACT_DEVELOPMENT_REQUIREMENTS
    ]

    assert exact_development_specs == EXACT_DEVELOPMENT_REQUIREMENTS
    assert checkov_specs == EXACT_CHECKOV_REQUIREMENTS
    assert all(">=" in requirement and ",<" in requirement for requirement in bounded_specs)


def test_default_requirements_contain_no_gpu_only_package() -> None:
    combined = "\n".join(
        requirement_lines(RUNTIME_REQUIREMENTS)
        + requirement_lines(DEVELOPMENT_REQUIREMENTS)
        + requirement_lines(CHECKOV_REQUIREMENTS)
    ).casefold()

    forbidden_tokens = ("cuda", "nvidia", "-gpu", "fastembed-gpu", "onnx-gpu")
    assert not any(token in combined for token in forbidden_tokens)


def test_runtime_and_ci_locks_are_cpu_only_after_transitive_resolution() -> None:
    runtime = w5_002_ci.validate_dependency_lock(RUNTIME_LOCK, "runtime")
    ci = w5_002_ci.validate_dependency_lock(CI_LOCK, "ci")
    checkov = w5_002_ci.validate_dependency_lock(CHECKOV_LOCK, "checkov")

    assert runtime["torch"].startswith("2.13.")
    assert ci["torch"].startswith("2.13.")
    assert "torch" not in checkov


def test_application_locks_exclude_orjson_and_share_the_serializer_stack() -> None:
    """Prevent CVE-2026-120506 from returning via either LangGraph SDK or LangSmith."""
    runtime = w5_002_ci.validate_dependency_lock(RUNTIME_LOCK, "runtime")
    ci = w5_002_ci.validate_dependency_lock(CI_LOCK, "ci")

    for packages in (runtime, ci):
        assert "orjson" not in packages
    for package in ("langgraph-sdk", "langsmith", "meteorjson"):
        assert runtime[package] == ci[package]


def test_all_python_locks_enforce_the_certifi_security_floor() -> None:
    for lock, profile in (
        (RUNTIME_LOCK, "runtime"),
        (CI_LOCK, "ci"),
        (CHECKOV_LOCK, "checkov"),
    ):
        packages = w5_002_ci.validate_dependency_lock(lock, profile)
        assert packages["certifi"] == MINIMUM_CERTIFI_VERSION


def test_all_python_locks_are_generated_for_exact_python_313_linux_with_uv() -> None:
    for lock in (RUNTIME_LOCK, CI_LOCK, CHECKOV_LOCK):
        text = lock.read_text(encoding="utf-8")
        for marker in (
            "autogenerated by uv",
            "--generate-hashes",
            "--no-build",
            "--no-python-downloads",
            "--python-platform x86_64-unknown-linux-gnu",
            "--python-version 3.13.15",
        ):
            assert marker in text
        assert "Python 3.11" not in text
        assert "--python-version 3.11" not in text


def test_bedrock_sdk_versions_are_exactly_bounded_and_compatible() -> None:
    runtime_lines = requirement_lines(RUNTIME_REQUIREMENTS)

    assert "boto3>=1.43.77,<1.44" in runtime_lines
    assert "botocore>=1.43.77,<1.44" in runtime_lines


def test_torch_is_bounded_to_the_approved_cpu_compatible_minor() -> None:
    assert "torch>=2.13,<2.14" in requirement_lines(RUNTIME_REQUIREMENTS)


def test_checkov_is_pinned_in_an_isolated_tool_environment() -> None:
    makefile = MAKEFILE.read_text(encoding="utf-8")

    assert requirement_lines(CHECKOV_REQUIREMENTS) == ["checkov==3.3.16"]
    assert "checkov" not in {
        package_name(line)
        for line in requirement_lines(DEVELOPMENT_REQUIREMENTS)
        if not line.startswith("-r ")
    }
    assert (
        "CHECKOV ?= E:/AI/.venvs/enterprise-ai-platform-checkov-3.3.16/Scripts/python.exe "
        "E:/AI/.venvs/enterprise-ai-platform-checkov-3.3.16/Scripts/checkov"
        in makefile.splitlines()
    )


def test_tflint_uses_the_approved_external_plugin_directory() -> None:
    makefile_lines = MAKEFILE.read_text(encoding="utf-8").splitlines()

    assert (
        "TFLINT_PLUGIN_DIR ?= E:/AI/.tflint-cache/enterprise-ai-platform-w5-001" in makefile_lines
    )
    assert "export TFLINT_PLUGIN_DIR" in makefile_lines
    assert not any("--plugin-dir" in line for line in makefile_lines)
    assert "\t$(TFLINT) --chdir=infra/bootstrap --config=$(CURDIR)/.tflint.hcl" in makefile_lines
    assert (
        "\t$(TFLINT) --chdir=infra/environments/sandbox --config=$(CURDIR)/.tflint.hcl"
        in makefile_lines
    )


def test_opentelemetry_dependencies_are_minimal_and_exactly_bounded() -> None:
    runtime_lines = requirement_lines(RUNTIME_REQUIREMENTS)

    assert "opentelemetry-api>=1.44,<1.45" in runtime_lines
    assert "opentelemetry-sdk>=1.44,<1.45" in runtime_lines
    assert "opentelemetry-exporter-otlp-proto-grpc>=1.44,<1.45" in runtime_lines
    assert not any(
        package_name(line).startswith("opentelemetry-instrumentation") for line in runtime_lines
    )
    assert {
        package_name(line)
        for line in runtime_lines
        if package_name(line).startswith("opentelemetry-exporter")
    } == {"opentelemetry-exporter-otlp-proto-grpc"}


def test_w6_002_uses_injected_export_and_owner_supplied_promtool() -> None:
    makefile = MAKEFILE.read_text(encoding="utf-8")
    assert "PROMTOOL ?= owner-must-supply-promtool-3.5.0" in makefile
    assert "$(PROMTOOL) check rules observability/alerts.yml" in makefile


def test_w6_003_adds_no_dependency_and_exposes_only_local_validation() -> None:
    makefile = MAKEFILE.read_text(encoding="utf-8")
    pyproject = (REPOSITORY_ROOT / "pyproject.toml").read_text(encoding="utf-8")

    assert "tools/w6_003_readiness.py" in pyproject
    assert "w6-003-validate:" in makefile
    assert "w6-003-source-identity:" in makefile
    assert "w6-003-tests:" in makefile
    assert "w6-003-evidence-validate:" in makefile
    section = makefile.split("w6-003-validate:", maxsplit=1)[1]
    for prohibited in ("docker ", "kubectl", "aws ", "terraform apply", "terraform destroy"):
        assert prohibited not in section


def test_w5_checkov_configuration_is_offline_and_cli_only() -> None:
    config = yaml.safe_load(CHECKOV_CONFIG.read_text(encoding="utf-8"))

    assert config == {
        "framework": ["terraform", "kubernetes"],
        "skip-download": True,
        "skip-results-upload": True,
        "download-external-modules": False,
        "compact": True,
        "quiet": True,
        "soft-fail": False,
    }
    assert "skip-check" not in config
    assert not any("api" in key.casefold() or "prisma" in key.casefold() for key in config)


def test_w5_policy_tools_use_exact_approved_external_executables() -> None:
    makefile_lines = MAKEFILE.read_text(encoding="utf-8").splitlines()

    assert (
        "CHECKOV ?= E:/AI/.venvs/enterprise-ai-platform-checkov-3.3.16/Scripts/python.exe "
        "E:/AI/.venvs/enterprise-ai-platform-checkov-3.3.16/Scripts/checkov" in makefile_lines
    )
    assert "OPA ?= E:/AI/.tools/opa/1.20.0/opa.exe" in makefile_lines
    assert "\t$(OPA) check --strict policies/opa" in makefile_lines
    assert "\t$(OPA) test policies/opa --verbose" in makefile_lines
    assert "\t$(CHECKOV) --config-file .checkov.yml -d infra" in makefile_lines
    assert not any("--download-external-modules" in line for line in makefile_lines)


def test_w5_policy_data_and_package_are_local_repository_inputs() -> None:
    policy = OPA_POLICY.read_text(encoding="utf-8")
    exception_data = OPA_EXCEPTIONS.read_text(encoding="utf-8")
    makefile = MAKEFILE.read_text(encoding="utf-8")

    assert "package enterprise_ai.terraform.plan" in policy.splitlines()
    assert "http.send" not in policy
    assert "registry_schema_version := data.schema_version" in policy
    assert "registry_exceptions := data.exceptions" in policy
    assert "object.get(data" not in policy
    assert '"schema_version": "w5-003.policy-exceptions.v1"' in exception_data
    assert (
        "policies/opa/terraform_plan.rego policies/opa/terraform_plan_test.rego "
        "policies/opa/exceptions.json --verbose"
    ) in makefile
    assert not (REPOSITORY_ROOT / "policies/opa/terraform.rego").exists()
    assert not (REPOSITORY_ROOT / "policies/opa/terraform_test.rego").exists()


def test_w5_002_python_locks_are_hash_locked_and_input_bound() -> None:
    lock_contracts = (
        (RUNTIME_LOCK, RUNTIME_REQUIREMENTS),
        (CI_LOCK, DEVELOPMENT_REQUIREMENTS),
        (CHECKOV_LOCK, CHECKOV_REQUIREMENTS),
    )
    for lock, source in lock_contracts:
        text = lock.read_text(encoding="utf-8")
        assert "--hash=sha256:" in text
        assert "git+" not in text
        assert "file://" not in text
        assert "--editable" not in text
        assert source.name in text
    for lock in (RUNTIME_LOCK, CI_LOCK):
        assert w5_002_ci.PYTORCH_INDEX_URL in lock.read_text(encoding="utf-8")
    checkov_text = CHECKOV_LOCK.read_text(encoding="utf-8")
    assert "--index-url" not in checkov_text
    assert "--extra-index-url" not in checkov_text
    assert "checkov==3.3.16" in CHECKOV_LOCK.read_text(encoding="utf-8")
    assert "checkov==" not in CI_LOCK.read_text(encoding="utf-8")
    assert w5_002_ci.PYTORCH_INDEX_URL not in checkov_text


def test_w5_002_workflows_install_locks_without_dependency_resolution() -> None:
    workflows = "\n".join(
        path.read_text(encoding="utf-8")
        for path in (
            REPOSITORY_ROOT / ".github/workflows/ci.yml",
            REPOSITORY_ROOT / ".github/workflows/plan-sandbox.yml",
            REPOSITORY_ROOT / ".github/workflows/security-scan.yml",
        )
    )

    assert "requirements-runtime.lock" in (
        REPOSITORY_ROOT / "docker/application.Dockerfile"
    ).read_text(encoding="utf-8")
    assert "requirements-ci.lock" in workflows
    assert "requirements-checkov.lock" in workflows
    assert workflows.count("--require-hashes --no-deps") >= 4
    assert "requirements-dev.txt" not in workflows
    assert "requirements-checkov.txt" not in workflows
    assert "Python 3.11.16" not in workflows
    assert workflows.count('python-version: "3.13.15"') == 4
