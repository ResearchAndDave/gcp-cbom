package main

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ResearchAndDave/gcp-cbom/internal/cbom"
	"github.com/ResearchAndDave/gcp-cbom/internal/collectors"
	"github.com/santhosh-tekuri/jsonschema/v6"
)

func TestCLIScanSummaryMergeAndGate(t *testing.T) {
	tmpDir := t.TempDir()
	outCBOM := filepath.Join(tmpDir, "gcp-cbom.json")
	fixtureNDJSON := filepath.Join("..", "..", "testdata", "cai_export.ndjson")
	workloadCBOM := filepath.Join("..", "..", "testdata", "workload_cbom.json")

	// 1. Scan offline CAI NDJSON export (multi-project + non-CMEK filtering + Tufte HTML)
	scanHTML := filepath.Join(tmpDir, "scan-report.html")
	var stdout, stderr bytes.Buffer
	code := run([]string{"scan", "--input", fixtureNDJSON, "-o", outCBOM, "--html", scanHTML, "--summary"}, &stdout, &stderr)
	if code != 0 {
		t.Fatalf("scan failed with code %d: %s", code, stderr.String())
	}
	scanHTMLBytes := mustReadFile(t, scanHTML)
	if !strings.Contains(string(scanHTMLBytes), "<!DOCTYPE html>") || strings.Contains(string(scanHTMLBytes), "ZgotmplZ") {
		t.Fatalf("invalid Tufte HTML generated from scan --html")
	}
	sumOut := stdout.String()
	for _, want := range []string{
		"GCP CBOM Summary",
		"filtered non-CMEK: 2",
		"Breakdown by GCP Project:",
		"golden-path-demo",
		"payments-prod",
	} {
		if !strings.Contains(sumOut, want) {
			t.Fatalf("expected summary output to contain %q:\n%s", want, sumOut)
		}
	}

	// Verify emitted JSON header & expected components/edges
	bom, err := readBOM(outCBOM, nil)
	if err != nil {
		t.Fatalf("readBOM failed: %v", err)
	}
	if err := cbom.ValidateGraph(bom); err != nil {
		t.Fatalf("ValidateGraph failed: %v", err)
	}
	if bom.BOMFormat != "CycloneDX" {
		t.Fatalf("unexpected bomFormat: %s", bom.BOMFormat)
	}

	var rawMap map[string]any
	if err := json.Unmarshal(mustReadFile(t, outCBOM), &rawMap); err != nil {
		t.Fatalf("unmarshal json: %v", err)
	}
	if rawMap["specVersion"] != "1.6" {
		t.Fatalf("expected specVersion 1.6, got %v", rawMap["specVersion"])
	}
	if strings.Contains(sumOut, "\n  123456 ") {
		t.Fatalf("expected numeric project 123456 to resolve to golden-path-demo:\n%s", sumOut)
	}
	for _, rc := range rawMap["components"].([]any) {
		cm := rc.(map[string]any)
		if cm["cryptoProperties"] != nil && cm["type"] != "cryptographic-asset" {
			t.Fatalf("expected cryptographic component %v to have type cryptographic-asset, got %v", cm["bom-ref"], cm["type"])
		}
	}

	hasImplicitTLS := false
	hasMLDSA := false
	hasKMS := false
	hasSQLTLS := false
	hasLogBucket := false
	for _, c := range *bom.Components {
		if c.BOMRef == "//storage.googleapis.com/golden-path-demo-sensitive-bucket" {
			if got := cbom.GetProperty(c, "gcp:project"); got != "golden-path-demo" {
				t.Fatalf("expected bucket gcp:project to resolve to golden-path-demo, got %q", got)
			}
		}
		if c.BOMRef == collectors.ImplicitDefaultTLSBomRef {
			hasImplicitTLS = true
		}
		if c.BOMRef == "alg:ml-dsa-65" {
			hasMLDSA = true
		}
		if cbom.GetProperty(c, cbom.PropAssetType) == "cloudkms.googleapis.com/CryptoKeyVersion" {
			hasKMS = true
		}
		if c.BOMRef == "//sqladmin.googleapis.com/projects/golden-path-demo/instances/orders-pg#tls" {
			hasSQLTLS = true
		}
		if c.BOMRef == "//logging.googleapis.com/projects/golden-path-demo/locations/global/buckets/audit-logs" {
			hasLogBucket = true
		}
		if strings.Contains(c.BOMRef, "unencrypted-scratch-disk") || strings.Contains(c.BOMRef, "public-assets") {
			t.Fatalf("non-CMEK resource %q should have been filtered out", c.BOMRef)
		}
	}
	if !hasImplicitTLS || !hasMLDSA || !hasKMS || !hasSQLTLS || !hasLogBucket {
		t.Fatalf("missing expected assets: implicitTLS=%v mldsa=%v kms=%v sqlTLS=%v logBucket=%v",
			hasImplicitTLS, hasMLDSA, hasKMS, hasSQLTLS, hasLogBucket)
	}

	// 2. Scan split directory with gzipped shard and verify identical component count
	shardDir := filepath.Join(tmpDir, "shards")
	if err := os.MkdirAll(shardDir, 0o755); err != nil {
		t.Fatalf("mkdir shards: %v", err)
	}
	lines := strings.Split(strings.TrimSpace(string(mustReadFile(t, fixtureNDJSON))), "\n")
	if err := os.WriteFile(filepath.Join(shardDir, "01.ndjson"), []byte(strings.Join(lines[:10], "\n")+"\n"), 0o600); err != nil {
		t.Fatalf("write shard 1: %v", err)
	}
	gzFile, err := os.Create(filepath.Join(shardDir, "02.ndjson.gz"))
	if err != nil {
		t.Fatalf("create shard 2: %v", err)
	}
	gz := gzip.NewWriter(gzFile)
	_, _ = gz.Write([]byte(strings.Join(lines[10:], "\n") + "\n"))
	_ = gz.Close()
	_ = gzFile.Close()

	dirOutCBOM := filepath.Join(tmpDir, "dir-cbom.json")
	stdout.Reset()
	stderr.Reset()
	dirCode := run([]string{"scan", "--input", shardDir, "-o", dirOutCBOM}, &stdout, &stderr)
	if dirCode != 0 {
		t.Fatalf("dir scan failed with code %d: %s", dirCode, stderr.String())
	}
	dirBOM, err := readBOM(dirOutCBOM, nil)
	if err != nil {
		t.Fatalf("readBOM dir failed: %v", err)
	}
	if len(*dirBOM.Components) != len(*bom.Components) {
		t.Fatalf("shard dir component count %d != single file %d", len(*dirBOM.Components), len(*bom.Components))
	}

	// 3. Policy gate --fail-on weak and --fail-on cnsa2
	stdout.Reset()
	stderr.Reset()
	gateCode := run([]string{"scan", "--input", fixtureNDJSON, "-o", filepath.Join(tmpDir, "gated.json"), "--fail-on", "weak"}, &stdout, &stderr)
	if gateCode != 2 {
		t.Fatalf("expected exit code 2 for --fail-on weak, got %d (stderr: %s)", gateCode, stderr.String())
	}
	stdout.Reset()
	stderr.Reset()
	cnsaGateCode := run([]string{"scan", "--input", fixtureNDJSON, "-o", filepath.Join(tmpDir, "gated-cnsa2.json"), "--fail-on", "cnsa2"}, &stdout, &stderr)
	if cnsaGateCode != 2 {
		t.Fatalf("expected exit code 2 for --fail-on cnsa2, got %d (stderr: %s)", cnsaGateCode, stderr.String())
	}

	// CNSA 2.0 compliant synthetic export (AES-256 + ML-DSA-87) must exit 0 under --fail-on cnsa2
	cnsaCompliantNDJSON := filepath.Join(tmpDir, "cnsa2-ok.ndjson")
	cnsaLines := strings.Join([]string{
		`{"name":"//cloudkms.googleapis.com/projects/p1/locations/us/keyRings/r/cryptoKeys/k-aes256/cryptoKeyVersions/1","assetType":"cloudkms.googleapis.com/CryptoKeyVersion","resource":{"location":"us","data":{"algorithm":"GOOGLE_SYMMETRIC_ENCRYPTION","state":"ENABLED"}}}`,
		`{"name":"//cloudkms.googleapis.com/projects/p1/locations/us/keyRings/r/cryptoKeys/k-mldsa87/cryptoKeyVersions/1","assetType":"cloudkms.googleapis.com/CryptoKeyVersion","resource":{"location":"us","data":{"algorithm":"PQ_SIGN_ML_DSA_87","state":"ENABLED"}}}`,
	}, "\n") + "\n"
	if err := os.WriteFile(cnsaCompliantNDJSON, []byte(cnsaLines), 0o600); err != nil {
		t.Fatalf("write cnsa2 fixture: %v", err)
	}
	stdout.Reset()
	stderr.Reset()
	cnsaOKCode := run([]string{"scan", "--input", cnsaCompliantNDJSON, "-o", filepath.Join(tmpDir, "cnsa2-ok.cbom.json"), "--fail-on", "cnsa2"}, &stdout, &stderr)
	if cnsaOKCode != 0 {
		t.Fatalf("expected exit code 0 for CNSA 2.0 compliant assets under --fail-on cnsa2, got %d (stderr: %s)", cnsaOKCode, stderr.String())
	}

	// 4. Summary subcommand
	stdout.Reset()
	stderr.Reset()
	sumCode := run([]string{"summary", "--input", outCBOM}, &stdout, &stderr)
	if sumCode != 0 {
		t.Fatalf("summary failed with code %d: %s", sumCode, stderr.String())
	}
	if !strings.Contains(stdout.String(), "Legacy VPN IKEv1") || !strings.Contains(stdout.String(), "TLS Default Fallback") {
		t.Fatalf("expected IKEv1 and TLS Default Fallback findings in summary:\n%s", stdout.String())
	}

	// 5. Merge subcommand
	mergedPath := filepath.Join(tmpDir, "merged.json")
	stdout.Reset()
	stderr.Reset()
	mergeCode := run([]string{"merge", "-o", mergedPath, outCBOM, workloadCBOM}, &stdout, &stderr)
	if mergeCode != 0 {
		t.Fatalf("merge failed with code %d: %s", mergeCode, stderr.String())
	}
	mergedBOM, err := readBOM(mergedPath, nil)
	if err != nil {
		t.Fatalf("readBOM merged failed: %v", err)
	}
	if err := cbom.ValidateGraph(mergedBOM); err != nil {
		t.Fatalf("ValidateGraph(mergedBOM) failed: %v", err)
	}
	assertJSONMatchesCycloneDX16Schema(t, mustReadFile(t, outCBOM))
	assertJSONMatchesCycloneDX16Schema(t, mustReadFile(t, mergedPath))
	foundWorkload := false
	for _, c := range *mergedBOM.Components {
		if c.BOMRef == "container:payment-api:openssl-conf" {
			foundWorkload = true
		}
	}
	if !foundWorkload {
		t.Fatalf("merged CBOM missing workload component")
	}
	for _, c := range *mergedBOM.Components {
		if c.BOMRef == "alg:aes-256-gcm" {
			if c.CryptoProperties == nil || c.CryptoProperties.AlgorithmProperties == nil || c.CryptoProperties.AlgorithmProperties.NistQuantumSecurityLevel == nil {
				t.Fatalf("expected merged alg:aes-256-gcm to preserve NistQuantumSecurityLevel")
			}
			if cbom.GetProperty(c, cbom.PropCNSA2Status) != "compliant" {
				t.Fatalf("expected merged alg:aes-256-gcm cnsa2-status=compliant, got %q", cbom.GetProperty(c, cbom.PropCNSA2Status))
			}
		}
		if c.BOMRef == "container:payment-api:openssl-conf" {
			if cbom.GetProperty(c, cbom.PropCNSA2Status) != "non-compliant" {
				t.Fatalf("expected merged workload TLS component cnsa2-status=non-compliant, got %q", cbom.GetProperty(c, cbom.PropCNSA2Status))
			}
			if cbom.GetProperty(c, cbom.PropSource) == "" {
				t.Fatalf("expected merged workload component to carry gcp:cbom:source")
			}
		}
	}

	// 6. Report subcommand
	standaloneHTML := filepath.Join(tmpDir, "standalone-report.html")
	stdout.Reset()
	stderr.Reset()
	repCode := run([]string{"report", "--input", outCBOM, "--title", "Fixture CBOM Report", "-o", standaloneHTML}, &stdout, &stderr)
	if repCode != 0 {
		t.Fatalf("report failed with code %d: %s", repCode, stderr.String())
	}
	repBytes := mustReadFile(t, standaloneHTML)
	if !strings.Contains(string(repBytes), "<title>Fixture CBOM Report</title>") || strings.Contains(string(repBytes), "ZgotmplZ") {
		t.Fatalf("invalid Tufte HTML generated from report subcommand")
	}

	// 7. Org flag validation errors
	for _, badArgs := range [][]string{
		{"scan", "--input", fixtureNDJSON, "--export-gcs", "gs://bkt/prefix"},
		{"scan", "--scope", "organizations/999", "--export-gcs", "https://bad/uri"},
		{"scan", "--scope", "organizations/999", "--cleanup-export"},
		{"scan", "--input", fixtureNDJSON, "--html", "-"},
	} {
		stdout.Reset()
		stderr.Reset()
		if got := run(badArgs, &stdout, &stderr); got != 1 {
			t.Fatalf("expected exit code 1 for args %v, got %d", badArgs, got)
		}
	}
}

func mustReadFile(t *testing.T, path string) []byte {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	return b
}

func assertJSONMatchesCycloneDX16Schema(t *testing.T, raw []byte) {
	t.Helper()
	schemaDir := filepath.Join("..", "..", "internal", "cbom", "testdata", "schema")
	compiler := jsonschema.NewCompiler()
	for _, f := range []struct {
		file string
		urls []string
	}{
		{"spdx.schema.json", []string{"spdx.schema.json", "http://cyclonedx.org/schema/spdx.schema.json"}},
		{"jsf-0.82.schemax.json", []string{"jsf-0.82.schema.json", "http://cyclonedx.org/schema/jsf-0.82.schema.json", "jsf-0.82.schemax.json"}},
		{"bom-1.6.schema.json", []string{"bom-1.6.schema.json", cbom.CycloneDX16Schema}},
	} {
		doc, err := jsonschema.UnmarshalJSON(bytes.NewReader(mustReadFile(t, filepath.Join(schemaDir, f.file))))
		if err != nil {
			t.Fatalf("unmarshal schema %s: %v", f.file, err)
		}
		for _, u := range f.urls {
			if err := compiler.AddResource(u, doc); err != nil {
				t.Fatalf("register schema %s: %v", u, err)
			}
		}
	}
	schema, err := compiler.Compile(cbom.CycloneDX16Schema)
	if err != nil {
		t.Fatalf("compile CycloneDX 1.6 schema: %v", err)
	}
	inst, err := jsonschema.UnmarshalJSON(bytes.NewReader(raw))
	if err != nil {
		t.Fatalf("unmarshal JSON instance: %v", err)
	}
	if err := schema.Validate(inst); err != nil {
		t.Fatalf("CycloneDX 1.6 schema validation failed: %v", err)
	}
}
