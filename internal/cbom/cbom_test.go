package cbom

import (
	"bytes"
	"encoding/json"
	"testing"
	"time"

	cdx "github.com/CycloneDX/cyclonedx-go"
	"github.com/ResearchAndDave/gcp-cbom/internal/catalog"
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

func TestMergeEnrichesExternalCBOMAndPreservesRichCryptoProps(t *testing.T) {
	bGCP := NewBuilder()
	bGCP.EnsureAlgorithm(catalog.LookupKMSAlgorithm("GOOGLE_SYMMETRIC_ENCRYPTION"))

	// External cbomkit-theia-like BOM with sparse alg:aes-256-gcm, RSA-2048 key, expired X.509 cert, and TLS 1.3 protocol
	extBOM := &cdx.BOM{
		BOMFormat:   cdx.BOMFormat,
		SpecVersion: cdx.SpecVersion1_6,
		Metadata: &cdx.Metadata{
			Component: &cdx.Component{
				Type: cdx.ComponentTypeApplication,
				Name: "my-workload-repo",
			},
		},
		Components: &[]cdx.Component{
			{
				BOMRef: "alg:aes-256-gcm",
				Type:   cdx.ComponentTypeCryptographicAsset,
				Name:   "AES-256-GCM",
				CryptoProperties: &cdx.CryptoProperties{
					AssetType: cdx.CryptoAssetTypeAlgorithm,
					AlgorithmProperties: &cdx.CryptoAlgorithmProperties{
						Primitive:              cdx.CryptoPrimitiveAE,
						ParameterSetIdentifier: "256",
						Mode:                   cdx.CryptoAlgorithmModeGCM,
					},
				},
			},
			{
				BOMRef: "ext:alg:rsa-2048",
				Type:   cdx.ComponentTypeCryptographicAsset,
				Name:   "RSA-2048",
				CryptoProperties: &cdx.CryptoProperties{
					AssetType: cdx.CryptoAssetTypeAlgorithm,
					AlgorithmProperties: &cdx.CryptoAlgorithmProperties{
						AlgorithmFamily:        "RSA",
						ParameterSetIdentifier: "2048",
					},
				},
			},
			{
				BOMRef: "ext:key:signing",
				Type:   cdx.ComponentTypeCryptographicAsset,
				Name:   "app-signing.key",
				CryptoProperties: &cdx.CryptoProperties{
					AssetType: cdx.CryptoAssetTypeRelatedCryptoMaterial,
					RelatedCryptoMaterialProperties: &cdx.RelatedCryptoMaterialProperties{
						Type:         cdx.RelatedCryptoMaterialTypePrivateKey,
						AlgorithmRef: cdx.BOMReference("ext:alg:rsa-2048"),
					},
				},
			},
			{
				BOMRef: "ext:cert:expired",
				Type:   cdx.ComponentTypeCryptographicAsset,
				Name:   "server.crt",
				CryptoProperties: &cdx.CryptoProperties{
					AssetType: cdx.CryptoAssetTypeCertificate,
					CertificateProperties: &cdx.CertificateProperties{
						SubjectName:           "CN=workload.local",
						NotValidAfter:         "2020-01-01T00:00:00Z",
						SignatureAlgorithmRef: cdx.BOMReference("ext:alg:rsa-2048"),
					},
				},
			},
			{
				BOMRef: "ext:tls:nginx",
				Type:   cdx.ComponentTypeCryptographicAsset,
				Name:   "nginx-ssl",
				CryptoProperties: &cdx.CryptoProperties{
					AssetType: cdx.CryptoAssetTypeProtocol,
					ProtocolProperties: &cdx.CryptoProtocolProperties{
						Type:    cdx.CryptoProtocolTypeTLS,
						Version: "1.1",
					},
				},
			},
		},
	}

	merged := Merge([]*cdx.BOM{bGCP.Build("organizations/999", "test"), extBOM}, "unified-cbom", "test")
	comps := make(map[string]cdx.Component)
	for _, c := range *merged.Components {
		comps[c.BOMRef] = c
	}

	// Shared alg:aes-256-gcm must keep GCP OID and NistQuantumSecurityLevel despite sparse second component.
	aes := comps["alg:aes-256-gcm"]
	if aes.CryptoProperties.OID != "2.16.840.1.101.3.4.1.46" || aes.CryptoProperties.AlgorithmProperties.NistQuantumSecurityLevel == nil || *aes.CryptoProperties.AlgorithmProperties.NistQuantumSecurityLevel != 1 {
		t.Fatalf("sparse external alg overwrote GCP cryptoProperties: %+v", aes.CryptoProperties)
	}
	if GetProperty(aes, PropCNSA2Status) != catalog.CNSA2StatusCompliant {
		t.Fatalf("expected alg:aes-256-gcm CNSA2Status=compliant, got %q", GetProperty(aes, PropCNSA2Status))
	}

	// External components should get gcp:cbom:source and enriched statuses + expiry.
	key := comps["ext:key:signing"]
	if GetProperty(key, PropSource) != "my-workload-repo" || GetProperty(key, PropQuantumStatus) != catalog.QuantumStatusVulnerable || GetProperty(key, PropCNSA2Status) != catalog.CNSA2StatusNonCompliant {
		t.Fatalf("unexpected enriched external key props: %+v", key.Properties)
	}

	cert := comps["ext:cert:expired"]
	if GetProperty(cert, "gcp:cert:expired") != "true" || GetProperty(cert, PropQuantumStatus) != catalog.QuantumStatusVulnerable {
		t.Fatalf("unexpected enriched external cert props: %+v", cert.Properties)
	}

	tls := comps["ext:tls:nginx"]
	if GetProperty(tls, PropQuantumStatus) != catalog.QuantumStatusWeak || GetProperty(tls, PropCNSA2Status) != catalog.CNSA2StatusNonCompliant {
		t.Fatalf("unexpected enriched external TLS props: %+v", tls.Properties)
	}
}
