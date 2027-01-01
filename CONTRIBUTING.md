# Contributing to `gcp-cbom`

Thank you for helping improve `gcp-cbom`!

## Prerequisites

- **Go:** Matches the version in [`go.mod`](go.mod) (`go 1.26.0` or compatible toolchain via `GOTOOLCHAIN=auto`)
- **Tools:** `git`, `gofmt` (included with Go)

## Codebase Layout

- `cmd/gcp-cbom/` — CLI entrypoint (`scan`, `summary`, `report`, `merge`, `version`) and end-to-end tests
- `internal/source/` — Live Cloud Asset Inventory (`ListAssets`, async `ExportAssets` -> GCS), offline file/`.gz`/dir/glob/GCS streaming, and non-CMEK early filtering
- `internal/catalog/` — GCP KMS / TLS / IKE / X.509 cryptographic metadata and NIST PQC security level mappings
- `internal/collectors/` — Domain collectors (`kms`, `pki`, `tls`, `sql`, `vpn`, `cmek`)
- `internal/cbom/` — Deterministic CycloneDX 1.6 BOM builder, ancestor/project attribution, and CBOM merging
- `internal/report/` — CLI posture summary renderer and self-contained zero-JS Tufte HTML report generator
- `testdata/` — Sanitized synthetic CAI NDJSON and workload CBOM fixtures

## Local Verification Checklist

Before opening a pull request, run the exact checks enforced by [`.github/workflows/ci.yml`](.github/workflows/ci.yml):

```bash
# 1. Enforce gofmt formatting (must produce no output)
test -z "$(gofmt -l .)"

# 2. Static analysis & race-enabled test suite (includes CycloneDX 1.6 schema & rapid property tests)
go vet ./...
go test -race -count=1 ./...

# 3. Build binary & run offline fixture smoke test
go build -o bin/gcp-cbom ./cmd/gcp-cbom
./bin/gcp-cbom scan \
  --input testdata/cai_export.ndjson \
  -o /tmp/ci.cbom.json \
  --html /tmp/ci-report.html \
  --summary
```

## Formal Verification & Fuzzing

- **Z3 SMT policy & live-catalog proofs** (install [`z3`](https://github.com/Z3Prover/z3) on `PATH`):
  ```bash
  z3 formal/policy.smt2
  go test -race -v ./internal/catalog -run TestFormalZ3
  ```
- **Native Go fuzzing targets** (run directly without polluting the workspace cache):
  ```bash
  go test ./internal/catalog    -fuzz=FuzzClassifyCryptoComponent    -fuzztime=10s -test.fuzzcachedir=/tmp/gcp-cbom-fuzz
  go test ./internal/source     -fuzz=FuzzStreamNDJSONOrArray        -fuzztime=10s -test.fuzzcachedir=/tmp/gcp-cbom-fuzz
  go test ./internal/collectors -fuzz=FuzzParseFirstX509PEM          -fuzztime=10s -test.fuzzcachedir=/tmp/gcp-cbom-fuzz
  go test ./internal/report     -fuzz=FuzzDecodeSummarizeRenderHTML  -fuzztime=10s -test.fuzzcachedir=/tmp/gcp-cbom-fuzz
  ```

## Design & Data Hygiene Guidelines

- **Read-only by design:** Never add write/mutating GCP control-plane API calls. Live scanning must stay runnable with `roles/cloudasset.viewer` (plus scoped GCS object permissions only when `--export-gcs` / `--cleanup-export` is requested).
- **Deterministic CycloneDX 1.6 output:** Sort components, dependencies, properties, and findings consistently so diffs and CI gates remain reproducible across runs.
- **No real org data or credentials in git:** Never commit real GCP organization IDs, customer/private project IDs, live CAI exports, `.cbom.json` outputs, HTML reports, or credentials into `testdata/`, tests, docs, or commit messages. Always use sanitized synthetic values (`golden-path-demo`, `payments-prod`, synthetic `123456` IDs).

## Pull Request Process

1. Branch from an up-to-date `main` branch (`git checkout -b feat/<short-name>` or `fix/<short-name>`).
2. Keep changes focused and add/update unit tests alongside collector, catalog, CBOM, or report modifications.
3. Ensure `Format, Vet, Test & Build` passes in GitHub Actions (`main` branch protection requires a passing up-to-date CI check before merging).
4. By contributing to this repository, you agree that your contributions will be licensed under the [Apache License, Version 2.0](LICENSE).
