# Security Policy

## Supported Versions

| Version | Supported |
| :--- | :--- |
| `0.4.x` | Yes |
| `0.3.x` | Yes |
| `0.2.x` | Yes |
| `< 0.2.0` | No |

## Reporting a Vulnerability

Please **do not** report security vulnerabilities through public GitHub issues, pull requests, or discussions.

Instead, submit a private report using GitHub Private Vulnerability Reporting:

- **Report privately:** <https://github.com/ResearchAndDave/gcp-cbom/security/advisories/new>

When reporting an issue, please include as much of the following as possible:

- The `gcp-cbom` version (`gcp-cbom version`) or commit SHA
- Steps to reproduce or a minimal, sanitized Cloud Asset Inventory (CAI) NDJSON snippet / CycloneDX 1.6 JSON input
- Affected CLI subcommand, collector (`kms`, `pki`, `tls`, `sql`, `vpn`, `cmek`), or report generator
- Description of the security impact and any suggested remediation

We aim to acknowledge new reports within **5 business days**, coordinate triage and fixes privately via the security advisory, and publish fixes alongside release notes once resolved.

## Security Model & Operator Guidance

- **Read-only control-plane discovery:** `gcp-cbom` requires only `roles/cloudasset.viewer` on the scanned GCP project, folder, or organization (`--scope`). If `--export-gcs` / `--cleanup-export` is used for asynchronous org exports, scope GCS object permissions (`roles/storage.objectAdmin` or `objectCreator` + `objectViewer`) to a dedicated staging bucket/prefix (`--cleanup-export` deletes only the unique prefix created for that run).
- **No private key extraction:** Collectors inspect public control-plane metadata, algorithm identifiers, X.509 public certificates, TLS/IKE policy profiles, and CMEK references—`gcp-cbom` never reads private key material or decrypted customer data.
- **Keep live org outputs out of version control:** Generated CBOM JSON (`*.cbom.json`) and Tufte HTML reports (`reports/`) contain infrastructure topology and key/certificate metadata from your environment. `.gitignore` excludes `*.cbom.json` and `reports/` by default—double-check before committing anything new.
- **Verify release artifacts:** Prebuilt cross-platform binaries attached to GitHub Releases include `checksums.txt`. Verify the SHA-256 checksum before running downloaded binaries in CI/CD or production environments.
