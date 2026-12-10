# `gcp-cbom` — Google Cloud Control-Plane CBOM Generator

[![CI](https://github.com/ResearchAndDave/gcp-cbom/actions/workflows/ci.yml/badge.svg)](https://github.com/ResearchAndDave/gcp-cbom/actions/workflows/ci.yml)
[![License](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)

`gcp-cbom` is a read-only Go CLI that discovers cryptographic assets across a Google Cloud **project, folder, or entire GCP Organization** via **Cloud Asset Inventory (CAI)** and emits a deterministic **OWASP CycloneDX 1.6 CBOM** (`cryptoProperties` + dependency graph) with Post-Quantum Cryptography (PQC) risk summaries, per-project breakdowns, self-contained Tufte HTML reports, and workload CBOM merging.

---

## Why This Project Exists

Preparing a Google Cloud environment for **Post-Quantum Cryptography (PQC)** migration and cryptographic compliance requires a complete, machine-readable **Cryptography Bill of Materials (CBOM)**—but two practical gaps existed in the ecosystem:

1. **No native turnkey GCP CBOM exporter:** Google Cloud provides discovery primitives (Cloud Asset Inventory, Cloud KMS PQC Insights, and Artifact Analysis SBOM export), yet no built-in GCP tool compiles organization-wide infrastructure cryptography into a standardized OWASP CycloneDX 1.6 CBOM.
2. **The open-source control-plane blind spot:** Open-source CBOM generators (`CBOMkit`, `cdxgen`, `cryptoscan`) focus on application source code and container images. They cannot see GCP control-plane cryptography—such as Cloud KMS keys and rotation lifecycles, Private CA & Certificate Manager certificates, Load Balancer `SslPolicy` cipher profiles (and silent `COMPATIBLE / TLS 1.0` defaults when no policy is attached), Network Security mTLS, Cloud SQL TLS enforcement, Cloud VPN IKE versions, or CMEK data-at-rest dependency graphs.

`gcp-cbom` closes that gap with a single, strictly read-only binary (`roles/cloudasset.viewer`) that scales from one project to an entire GCP Organization, merges cleanly with workload CBOMs (`gcp-cbom merge`), gates CI builds (`--fail-on`), and produces print-ready Edward Tufte-style HTML reports (`gcp-cbom report` / `scan --html`).

---

## What It Inventories

| Collector | GCP Asset Types | CycloneDX `cryptoProperties.assetType` | Highlights |
| :--- | :--- | :--- | :--- |
| **`kms`** | `CryptoKey`, `CryptoKeyVersion` | `related-crypto-material` + `algorithm` | Maps symmetric, RSA, ECDSA, Ed25519, HMAC, and NIST PQC (`PQ_SIGN_ML_DSA_*`, `PQ_SIGN_SLH_DSA_*`, `ML_KEM_*`, `KEM_XWING`) algorithms, OIDs, key states, and `nistQuantumSecurityLevel`. |
| **`pki`** | Compute `SslCertificate`, Certificate Manager `Certificate`, Private CA `CertificateAuthority` & `Certificate` | `certificate` + `related-crypto-material` + `algorithm` | Parses embedded X.509 PEM chains (subject, issuer, serial, validity, expiry countdown, signature & public key algorithms) and links CAS authorities to backing KMS key versions. |
| **`tls`** | Compute `SslPolicy`, `TargetHttpsProxy`, `TargetSslProxy`, Network Security `ServerTlsPolicy` & `ClientTlsPolicy` | `protocol` (`tls`) | Expands `COMPATIBLE`, `MODERN`, `RESTRICTED`, `FIPS_202205`, and `CUSTOM` profiles into IANA cipher suites, flags proxies without an `SslPolicy` (`COMPATIBLE / TLS 1.0`), and tracks mTLS / `allowOpen` policies. |
| **`sql`** | Cloud SQL `Instance` (`sqladmin.googleapis.com/Instance`) | `protocol` (`tls`) + `certificate` | Audits TLS enforcement (`sslMode` / `requireSsl`), mTLS client-cert requirements, and parses `serverCaCert` X.509 certificates. |
| **`vpn`** | Compute `VpnTunnel` | `protocol` (`ike`) | Tracks IKEv1 vs. IKEv2 tunnels and flags deprecated IKEv1 tunnels. |
| **`cmek`** | GCS `Bucket`, BigQuery `Dataset`, Cloud SQL `Instance`, Compute `Disk`, GKE `Cluster`, Secret Manager `Secret`, Artifact Registry `Repository`, Cloud Logging `LogBucket`, Pub/Sub `Topic`, Cloud Spanner `Database`, Cloud Run `Service` | `data` / `application` + `dependencies` | Streams and drops non-CMEK resources early during ingestion; trims kept payloads and links CMEK-encrypted resources to their Cloud KMS keys/versions. |

Every GCP component is stamped with hierarchy properties (`gcp:project`, `gcp:folders`, `gcp:organization`, `gcp:ancestors`) for multi-project org attribution.

---

## Prerequisites & IAM

### Live Project / Organization Scans
* **Read-only CAI viewer:** `roles/cloudasset.viewer` granted on the target scope (`projects/<id>`, `folders/<id>`, or `organizations/<id>`).
* **Quota / billing project:** For `organizations/...` and `folders/...` scopes using user ADC, pass `--quota-project <project-id>` (or set `GOOGLE_CLOUD_QUOTA_PROJECT`) pointing to a project with `cloudasset.googleapis.com` enabled.

### Async Org Export Mode (`--export-gcs`)
For large organizations (hundreds/thousands of projects), `--export-gcs gs://bucket/prefix` triggers CAI's asynchronous `ExportAssets` into a unique per-run GCS prefix (`.../gcp-cbom-<timestamp>-<id>/assets`), streams all resulting shards directly from GCS, and optionally deletes only that run's shards (`--cleanup-export`):
* Caller needs `roles/cloudasset.viewer` on the org/folder, plus `roles/storage.objectAdmin` (or `objectCreator` + `objectViewer`) on the staging GCS bucket.
* The Cloud Asset Inventory service agent (`service-org-<ORG_ID>@gcp-sa-cloudasset.iam.gserviceaccount.com` or project service agent) needs `roles/storage.objectCreator` on the staging GCS bucket.

---

## Quick Start

### Install
```bash
# Install directly with Go
go install github.com/ResearchAndDave/gcp-cbom/cmd/gcp-cbom@latest
```
Prebuilt binaries for Linux (`amd64`/`arm64`), macOS (`amd64`/`arm64`), and Windows (`amd64`) with SHA-256 checksums are attached to GitHub Releases for `v*` tags.

### Build
```bash
go build -o bin/gcp-cbom ./cmd/gcp-cbom
```

### Offline Scan (Single File, `.gz`, Directory, Glob, or `gs://`)
```bash
# Single file (supports non-CMEK filtering and multi-project summary)
./bin/gcp-cbom scan --input testdata/cai_export.ndjson -o gcp-cbom.json --summary

# Directory of sharded / gzipped exports, or glob pattern
./bin/gcp-cbom scan --input "./exports/*.ndjson.gz" -o org-cbom.json --summary

# Stream directly from sharded GCS export
./bin/gcp-cbom scan --input gs://YOUR_BUCKET/cai-export/assets --quota-project YOUR_QUOTA_PROJECT -o org-cbom.json --summary
```

### Live Scan (Project or Organization)
```bash
# Single project
./bin/gcp-cbom scan --scope projects/YOUR_PROJECT_ID -o cbom.json --summary

# Small-to-medium organization (synchronous ListAssets)
./bin/gcp-cbom scan --scope organizations/YOUR_ORG_ID --quota-project YOUR_QUOTA_PROJECT -o org-cbom.json --summary

# Large organization (async CAI ExportAssets -> GCS -> streaming CBOM + cleanup)
./bin/gcp-cbom scan \
  --scope organizations/YOUR_ORG_ID \
  --quota-project YOUR_QUOTA_PROJECT \
  --export-gcs gs://YOUR_STAGING_BUCKET/cbom-tmp \
  --cleanup-export \
  --timeout 20m \
  -o org-cbom.json \
  --summary
```

### Summarize, Render Tufte HTML Report, Gate in CI, & Merge
```bash
./bin/gcp-cbom summary --input org-cbom.json

# Self-contained, print-ready Edward Tufte HTML report (from an existing CBOM or directly during scan)
./bin/gcp-cbom report --input org-cbom.json -o org-report.html
./bin/gcp-cbom scan --input testdata/cai_export.ndjson -o gcp-cbom.json --html gcp-report.html --summary

# Exit code 2 if weak/deprecated crypto (TLS < 1.2, CBC, IKEv1, SHA-1, expired certs) is found
./bin/gcp-cbom scan --input testdata/cai_export.ndjson -o gcp-cbom.json --fail-on weak

# Merge GCP control-plane CBOM with container/code CBOMs (cbomkit-theia, cryptoscan, cdxgen)
./bin/gcp-cbom merge -o unified-cbom.json gcp-cbom.json testdata/workload_cbom.json
```

---

## Sample Report

Generated from the sanitized multi-project fixture [`testdata/cai_export.ndjson`](testdata/cai_export.ndjson) via:

```bash
./bin/gcp-cbom scan \
  --input testdata/cai_export.ndjson \
  -o sample.cbom.json \
  --html docs/sample-report.html \
  --title "Sample GCP Organization — Cryptographic Bill of Materials" \
  --summary
```

* **Interactive self-contained Tufte HTML report:** [`docs/sample-report.html`](docs/sample-report.html) *(zero JavaScript, print-ready)*

![Sample Edward Tufte CBOM HTML Report](docs/sample-report.png)

<details>
<summary>CLI <code>--summary</code> output for the same fixture</summary>

```text
GCP CBOM Summary (offline:testdata/cai_export.ndjson)
============================================================
Assets scanned:        27 across 1 file(s) (kept: 25, filtered non-CMEK: 2)
Total components:      36
  Algorithms:          7
  Keys / Material:     10
  Certificates:        3
  Protocols:           6
  Linked GCP assets:   10

Active Cryptographic Asset Posture:
  quantum-safe:        6
  quantum-vulnerable:  17
  weak-or-deprecated:  2
  unknown:             1

Breakdown by GCP Project:
  PROJECT                      CRYPTO   SAFE   VULN   WEAK  CMEK+ FINDINGS
  golden-path-demo                 15      4      9      1     10        3
  payments-prod                     3      0      3      0      0        1

Findings (4):
  [HIGH] Legacy VPN IKEv1: Cloud VPN tunnel uses deprecated IKEv1; migrate to IKEv2
         project:  golden-path-demo
         resource: //compute.googleapis.com/projects/golden-path-demo/regions/us-central1/vpnTunnels/legacy-ikev1-tunnel
  [HIGH] TLS Default Fallback: Load balancer proxy has no SslPolicy attached; GCP defaults to COMPATIBLE / TLS 1.0
         project:  golden-path-demo
         resource: //compute.googleapis.com/projects/golden-path-demo/global/targetHttpsProxies/legacy-unattached-proxy
  [MEDIUM] PQC Migration Candidate: Active KMS version uses quantum-vulnerable algorithm RSA_SIGN_PSS_2048_SHA256 (2 dependent references)
         project:  golden-path-demo
         resource: //cloudkms.googleapis.com/projects/golden-path-demo/locations/us-central1/keyRings/app-ring/cryptoKeys/ca-signing-rsa/cryptoKeyVersions/1
  [MEDIUM] PQC Migration Candidate: Active KMS version uses quantum-vulnerable algorithm EC_SIGN_P256_SHA256 (1 dependent references)
         project:  payments-prod
         resource: //cloudkms.googleapis.com/projects/payments-prod/locations/us-east1/keyRings/pay-ring/cryptoKeys/signing-ecdsa/cryptoKeyVersions/1
```

</details>

---

## Running Tests

```bash
go vet ./...
go test -race -v ./...
```

---

## License

Licensed under the [Apache License, Version 2.0](LICENSE).
