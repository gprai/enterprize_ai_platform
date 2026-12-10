# Supply-chain failure diagnostics

The trusted main-only security scan still stops at the first scanner failure.
Grype `--fail-on critical` and Trivy's Critical exit gates are unchanged. A scan
failure cannot become release eligibility or a successful candidate build gate.

Before raw-file cleanup, a failure-only step reduces available scanner JSON into
one bounded `supply-chain-failure.json` artifact (seven-day retention). It records
source commit, workflow run/attempt, immutable image references, scanner versions,
database identity hashes, raw report hashes, Critical vulnerability IDs, package
names/versions and reported fixed versions. It excludes raw reports, descriptions,
file locations, credentials, Docker configuration and the candidate archive.

Missing later scans are `NOT_RUN`; malformed reports are
`REPORT_UNAVAILABLE_OR_INVALID`. Zero reported Critical findings are labelled
`NO_CRITICAL_REPORTED`, not a clean-image certification. Coverage remains
`INDETERMINATE`: Trivy's skipped packages and cross-scanner disagreements still
need reconciliation. At most 1,000 Critical matches per report and 20 fixed
versions per match are retained; report truncation is explicit. Output is capped
at 2 MB. Invalid identifier fields are omitted as null rather than echoed.

The diagnostics are separate from the existing successful-release artifact
allowlist and do not add a waiver, change image pins, suppress findings or publish
an image. Cleanup always runs, including if report generation or upload fails.

For the observed December 10 failure, the old workflow deleted the native Grype
builder report and uploaded no artifacts. Its exact CVE inventory is therefore
unavailable. A new scan uses a newly captured database snapshot and must not be
represented as recovery of the deleted historical report.

After this correction is reviewed and merged to main, run `security-scan.yml`
against that main commit. Re-running an older failed run uses its old workflow
and will not include this fix. Approve the protected sandbox environment when
GitHub requests it. Download `supply-chain-failure-<run-id>-<attempt>` if the
Critical gate fails. Review each finding and vendor remediation before proposing
any new image digests. No deployment, image publication or Terraform run is part
of this diagnostic workflow.

Local validation: 75 focused unit, workflow-contract, security, feature,
composition and rollback tests passed. Ruff lint/format, strict mypy, actionlint,
the five-file secret scan and whitespace checks passed. These are offline checks;
the Critical inventory remains pending the protected-main diagnostic rerun.
