package cbom

import (
	"bytes"
	"encoding/json"
	"testing"
	"time"

	cdx "github.com/CycloneDX/cyclonedx-go"
	"github.com/ResearchAndDave/cbom-generator/internal/catalog"
)

func TestDeterministicBuildAndRoundTrip(t *testing.T) {
	fixedTime := time.Date(2026, 12, 10, 10, 0, 0, 0, time.UTC)

	buildOnce := func(reverse bool) []byte {
		b := NewBuilder()
		b.nowFunc = func() time.Time { return fixedTime }
		b.serialNumberFunc = func() string { return "urn:uuid:00000000-0000-4000-8000-000000000001" }

		a1 := catalog.LookupKMSAlgorithm("GOOGLE_SYMMETRIC_ENCRYPTION")
		a2 := catalog.LookupKMSAlgorithm("PQ_SIGN_ML_DSA_65")
		if reverse {
			b.EnsureAlgorithm(a2)
			b.EnsureAlgorithm(a1)
			b.AddDependency("key-b", a2.BomRef)
			b.AddDependency("key-a", a1.BomRef)
		} else {
			b.EnsureAlgorithm(a1)
			b.EnsureAlgorithm(a2)
			b.AddDependency("key-a", a1.BomRef)
			b.AddDependency("key-b", a2.BomRef)
		}
		// Duplicate EnsureAlgorithm should deduplicate
		b.EnsureAlgorithm(a1)

		bom := b.Build("projects/demo", "0.1.0")
		var buf bytes.Buffer
		if err := EncodeJSON(bom, &buf); err != nil {
			t.Fatalf("EncodeJSON failed: %v", err)
		}
		return buf.Bytes()
	}

	out1 := buildOnce(false)
	out2 := buildOnce(true)
	if !bytes.Equal(out1, out2) {
		t.Fatalf("expected byte-identical deterministic JSON output:\n%s\n---\n%s", string(out1), string(out2))
	}

	// Verify CycloneDX 1.6 metadata and round-trip decode
	var raw map[string]any
	if err := json.Unmarshal(out1, &raw); err != nil {
		t.Fatalf("unmarshal json: %v", err)
	}
	if raw["bomFormat"] != "CycloneDX" || raw["specVersion"] != "1.6" {
		t.Fatalf("unexpected header: bomFormat=%v specVersion=%v", raw["bomFormat"], raw["specVersion"])
	}
	rawComps, ok := raw["components"].([]any)
	if !ok || len(rawComps) != 2 {
		t.Fatalf("expected 2 raw components, got %v", raw["components"])
	}
	for _, rc := range rawComps {
		cm := rc.(map[string]any)
		if cm["type"] != "cryptographic-asset" {
			t.Fatalf("expected type cryptographic-asset, got %v", cm["type"])
		}
	}

	decoded, err := DecodeJSON(bytes.NewReader(out1))
	if err != nil {
		t.Fatalf("DecodeJSON failed: %v", err)
	}
	if decoded.Components == nil || len(*decoded.Components) != 2 {
		t.Fatalf("expected 2 deduplicated components, got %+v", decoded.Components)
	}
}

func TestMergeDeduplicatesByBOMRef(t *testing.T) {
	b1 := NewBuilder()
	b1.EnsureAlgorithm(catalog.LookupKMSAlgorithm("GOOGLE_SYMMETRIC_ENCRYPTION"))
	b1.UpsertComponent(cdx.Component{
		BOMRef: "gcp:kms:key-1",
		Type:   cdx.ComponentTypeCryptographicAsset,
		Name:   "key-1",
		Properties: &[]cdx.Property{
			{Name: "gcp:source", Value: "control-plane"},
		},
	})
	b1.AddDependency("gcp:kms:key-1", "alg:aes-256-gcm")

	b2 := NewBuilder()
	b2.EnsureAlgorithm(catalog.LookupKMSAlgorithm("AES_256_GCM")) // shares bom-ref alg:aes-256-gcm
	b2.UpsertComponent(cdx.Component{
		BOMRef: "workload:openssl",
		Type:   cdx.ComponentTypeCryptographicAsset,
		Name:   "OpenSSL",
	})
	b2.AddDependency("workload:openssl", "alg:aes-256-gcm")

	merged := Merge([]*cdx.BOM{b1.Build("gcp", "test"), b2.Build("workload", "test")}, "unified", "test")
	if merged.Components == nil || len(*merged.Components) != 3 {
		t.Fatalf("expected 3 deduplicated components after merge, got %d", len(*merged.Components))
	}
	if merged.Dependencies == nil || len(*merged.Dependencies) != 2 {
		t.Fatalf("expected 2 dependency entries after merge, got %d", len(*merged.Dependencies))
	}
}

func TestResolveProjectIDs(t *testing.T) {
	b := NewBuilder()
	b.UpsertComponent(cdx.Component{
		BOMRef: "//storage.googleapis.com/my-bucket",
		Type:   cdx.ComponentTypeData,
		Name:   "my-bucket",
		Properties: &[]cdx.Property{
			{Name: "gcp:project", Value: "111222333444"},
		},
	})
	b.ResolveProjectIDs(map[string]string{"111222333444": "demo-iac-core-0"})
	bom := b.Build("organizations/999", "test")
	c := (*bom.Components)[0]
	if GetProperty(c, "gcp:project") != "demo-iac-core-0" {
		t.Fatalf("expected resolved project ID, got %q", GetProperty(c, "gcp:project"))
	}
	if GetProperty(c, "gcp:project-number") != "111222333444" {
		t.Fatalf("expected preserved project-number, got %q", GetProperty(c, "gcp:project-number"))
	}
}
