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

## Python base-image correction, December 10, 2026

Diagnostic run `48553289483` subsequently preserved one unique Critical CVE,
`CVE-2026-115557`, across four builder APK packages: `python-3.13`,
`python-3.13-base`, `python-3.13-base-dev`, and `python-3.13-dev`. Installed version
was `3.13.16_git20261016-r1`; Grype reported the fix in
`3.13.18_git20261030-r0`. Runtime and composed-image scans were `NOT_RUN`.
Trivy's zero reported Critical findings did not establish complete coverage.

The replacement Linux AMD64 references use `cgr.dev/vayunetrix.com/python`:

| Role | Tag | Manifest digest | Parent index digest |
| --- | --- | --- | --- |
| Builder | `3.13.18-dev` | `sha256:3f6c567f77b16c1111d0b9d18ce9408528054a31c25e5edd8340e9195bc75ad3` | `sha256:8ffcfa7a35c07e46eaf729bc671e7d3e0d6f8e480e363b63dbdef55774ca6c32` |
| Runtime | `3.13.18` | `sha256:77e3f08e0e97594e3605aff6aec1dd249fcbfce9552e1aaac7f768e79937e39d` | `sha256:ccdb9741ae6de098d4203805dcfbf80b60df12d067873cbe4920651a6a1b7320` |

Authenticated catalog history and direct registry manifest reads confirmed these
identities. Cosign verified both SPDX attestations, including image subject,
certificate trust and transparency-log inclusion, against issuer
`https://issuer.enforce.dev` and the organization's exact APKO builder/catalog
syncer identities obtained from its account associations. The observed signer
was `aa888873e7562afaaf4bafc98738afaeeda9c4c1/112fa341f3a053a0`.
Both inventories contain Python `3.13.18_git20261208-r0` and glibc `2.44-r32`.
The fresh image scans identify the operating-system family as `chainguard`;
the generated identity and its validation now use that observed family.
Python's [security release announcement](https://blog.python.org/2026/10/python-3152-31410-31318-31216-31118/)
identifies 3.13.18 as fixing the compromised-certificate issue.

Active pins must agree across the Dockerfile, workflow, Makefile, CI config and
Python contract. Regression tests enforce that agreement and reject the prior
Python package revision in replacement identities. The old config's zero counts,
152/56 Trivy package skips and two accepted Medium findings described the old
images; they are historical evidence only, not qualification of these digests.
The replacement config therefore uses `REQUIRES_FRESH_SCAN`, null scan counts
and no inherited accepted findings. Live digest-bound reports remain mandatory;
Critical gates, scanner-disagreement controls and the no-waiver rule are unchanged.

Verification status: publisher identity/package verification passed; 80 focused
tests, Ruff lint/format, strict mypy, actionlint, source/config validation and the
1,043-file secret scan passed. Trivy 0.74.0 reported zero Critical findings for
both bases, but skipped 158 builder packages and 56 runtime packages because of
PURL namespace mismatches. Coverage remains incomplete. Grype's local database
download stalled; its scans and the protected-main composed-image scan remain
pending. Nothing has been deployed or image-published by this correction.
