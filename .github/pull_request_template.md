## Summary

<!-- Briefly describe what this PR changes and why. -->

## Related Issue

<!-- Closes # -->

## Verification & Hygiene Checklist

- [ ] `test -z "$(gofmt -l .)"` passes with no formatting diffs
- [ ] `go vet ./...` passes
- [ ] `go test -race -count=1 ./...` passes across all packages
- [ ] `go build -o bin/gcp-cbom ./cmd/gcp-cbom && ./bin/gcp-cbom scan --input testdata/cai_export.ndjson -o /tmp/ci.cbom.json --html /tmp/ci-report.html --summary` succeeds
- [ ] Read-only GCP control-plane posture is preserved (`roles/cloudasset.viewer`, no mutating API calls)
- [ ] No real GCP organization IDs, private project IDs, live CAI exports, or credentials are included in code, tests, fixtures, or screenshots
