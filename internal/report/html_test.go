package report

import (
	"bytes"
	"strings"
	"testing"

	cdx "github.com/CycloneDX/cyclonedx-go"
	"github.com/ResearchAndDave/gcp-cbom/internal/catalog"
	"github.com/ResearchAndDave/gcp-cbom/internal/cbom"
	"github.com/ResearchAndDave/gcp-cbom/internal/source"
)

func TestRenderHTMLTufteReportAndEscaping(t *testing.T) {
	b := cbom.NewBuilder()
	b.EnsureAlgorithm(catalog.LookupKMSAlgorithm("GOOGLE_SYMMETRIC_ENCRYPTION"))
	b.EnsureAlgorithm(catalog.LookupKMSAlgorithm("RSA_SIGN_PSS_2048_SHA256"))
	b.UpsertComponent(cdx.Component{
		BOMRef: "//compute.googleapis.com/projects/proj-a/global/sslPolicies/pqc-tls13",
		Type:   cdx.ComponentTypeCryptographicAsset,
		Name:   "pqc-tls13",
		CryptoProperties: &cdx.CryptoProperties{
			AssetType: cdx.CryptoAssetTypeProtocol,
			ProtocolProperties: &cdx.CryptoProtocolProperties{
				Type:    cdx.CryptoProtocolTypeTLS,
				Version: "1.3",
			},
		},
		Properties: &[]cdx.Property{
			{Name: cbom.PropAssetType, Value: "compute.googleapis.com/SslPolicy"},
			{Name: cbom.PropQuantumStatus, Value: catalog.QuantumStatusSafe},
			{Name: cbom.PropCNSA2Status, Value: catalog.CNSA2StatusNonCompliant},
			{Name: "gcp:tls:profile", Value: "RESTRICTED"},
			{Name: "gcp:tls:post-quantum-key-exchange", Value: "ENABLED"},
			{Name: "gcp:project", Value: "proj-a"},
		},
	})

	keyRef := "//cloudkms.googleapis.com/projects/proj-a/locations/us-central1/keyRings/ring-a/cryptoKeys/data-key"
	b.UpsertComponent(cdx.Component{
		BOMRef: keyRef,
		Type:   cdx.ComponentTypeCryptographicAsset,
		Name:   "data-key",
		CryptoProperties: &cdx.CryptoProperties{
			AssetType: cdx.CryptoAssetTypeRelatedCryptoMaterial,
			RelatedCryptoMaterialProperties: &cdx.RelatedCryptoMaterialProperties{
				Type: cdx.RelatedCryptoMaterialTypeSecretKey,
				ID:   "data-key",
			},
		},
		Properties: &[]cdx.Property{
			{Name: cbom.PropAssetType, Value: "cloudkms.googleapis.com/CryptoKey"},
			{Name: cbom.PropQuantumStatus, Value: catalog.QuantumStatusSafe},
			{Name: "gcp:project", Value: "proj-a"},
			{Name: "gcp:location", Value: "us-central1"},
			{Name: "gcp:kms:protection-level", Value: "HSM"},
			{Name: "gcp:kms:rotation-period", Value: "7776000s"},
			{Name: "gcp:kms:template-algorithm", Value: "GOOGLE_SYMMETRIC_ENCRYPTION"},
		},
	})
	ver1 := keyRef + "/cryptoKeyVersions/1"
	ver2 := keyRef + "/cryptoKeyVersions/2"
	b.UpsertComponent(cdx.Component{
		BOMRef: ver1,
		Type:   cdx.ComponentTypeCryptographicAsset,
		Name:   "data-key/v1",
		CryptoProperties: &cdx.CryptoProperties{
			AssetType: cdx.CryptoAssetTypeRelatedCryptoMaterial,
			RelatedCryptoMaterialProperties: &cdx.RelatedCryptoMaterialProperties{
				Type:         cdx.RelatedCryptoMaterialTypeSecretKey,
				State:        cdx.CryptoKeyStateDestroyed,
				CreationDate: "2026-01-01T00:00:00Z",
			},
		},
		Properties: &[]cdx.Property{
			{Name: cbom.PropAssetType, Value: "cloudkms.googleapis.com/CryptoKeyVersion"},
			{Name: cbom.PropQuantumStatus, Value: catalog.QuantumStatusSafe},
			{Name: "gcp:kms:state", Value: "DESTROYED"},
			{Name: "gcp:kms:algorithm", Value: "GOOGLE_SYMMETRIC_ENCRYPTION"},
			{Name: "gcp:project", Value: "proj-a"},
		},
	})
	b.UpsertComponent(cdx.Component{
		BOMRef: ver2,
		Type:   cdx.ComponentTypeCryptographicAsset,
		Name:   "data-key/v2",
		CryptoProperties: &cdx.CryptoProperties{
			AssetType: cdx.CryptoAssetTypeRelatedCryptoMaterial,
			RelatedCryptoMaterialProperties: &cdx.RelatedCryptoMaterialProperties{
				Type:         cdx.RelatedCryptoMaterialTypeSecretKey,
				State:        cdx.CryptoKeyStateActive,
				CreationDate: "2026-04-01T00:00:00Z",
			},
		},
		Properties: &[]cdx.Property{
			{Name: cbom.PropAssetType, Value: "cloudkms.googleapis.com/CryptoKeyVersion"},
			{Name: cbom.PropQuantumStatus, Value: catalog.QuantumStatusSafe},
			{Name: "gcp:kms:state", Value: "ENABLED"},
			{Name: "gcp:kms:algorithm", Value: "GOOGLE_SYMMETRIC_ENCRYPTION"},
			{Name: "gcp:project", Value: "proj-a"},
		},
	})
	b.AddDependency(keyRef, ver1)
	b.AddDependency(keyRef, ver2)
	b.AddDependency(ver2, "alg:aes-256-gcm")

	// CMEK bucket + XSS payload in bucket name to verify strict HTML escaping
	b.UpsertComponent(cdx.Component{
		BOMRef: "//storage.googleapis.com/xss-bucket",
		Type:   cdx.ComponentTypeData,
		Name:   `<script>alert("xss")</script>`,
		Properties: &[]cdx.Property{
			{Name: cbom.PropAssetType, Value: "storage.googleapis.com/Bucket"},
			{Name: "gcp:cmek:enabled", Value: "true"},
			{Name: "gcp:cmek:kms-key-ref", Value: keyRef},
			{Name: "gcp:project", Value: "proj-a"},
			{Name: "gcp:location", Value: "us-central1"},
		},
	})
	b.AddDependency("//storage.googleapis.com/xss-bucket", keyRef)

	bom := b.Build("organizations/999000111222", "0.2.0-org")
	sum := Summarize(bom)
	sum.ScanStats = &source.FetchStats{Scanned: 12, Kept: 6, Filtered: 6}

	var buf bytes.Buffer
	if err := RenderHTML(bom, sum, HTMLOptions{Title: "Tufte Test Report"}, &buf); err != nil {
		t.Fatalf("RenderHTML failed: %v", err)
	}
	html := buf.String()

	for _, must := range []string{
		"<!DOCTYPE html>",
		"</html>",
		"<title>Tufte Test Report</title>",
		"<svg",
		"dot-active",
		"dot-inactive",
		"90d",
		"AES-256-GCM",
		"CNSA 2.0",
		"compliant",
		"RESTRICTED, pqcKex=ENABLED",
		"proj-a",
		"&lt;script&gt;alert(&#34;xss&#34;)&lt;/script&gt;",
		".table-wrap.wide {\n    clear: both;",
		"h2 {\n    clear: both;",
	} {
		if !strings.Contains(html, must) {
			t.Fatalf("expected HTML report to contain %q", must)
		}
	}
	for _, forbid := range []string{"ZgotmplZ", "<script>", "NaN"} {
		if strings.Contains(html, forbid) {
			t.Fatalf("HTML report must not contain %q", forbid)
		}
	}
}

func TestRenderHTMLMinimalEmptyCBOM(t *testing.T) {
	b := cbom.NewBuilder()
	bom := b.Build("projects/empty", "0.2.0-org")
	sum := Summarize(bom)

	var buf bytes.Buffer
	if err := RenderHTML(bom, sum, HTMLOptions{}, &buf); err != nil {
		t.Fatalf("RenderHTML on empty CBOM failed: %v", err)
	}
	html := buf.String()
	if strings.Contains(html, "ZgotmplZ") || strings.Contains(html, "NaN") {
		t.Fatalf("unexpected template artifact in minimal HTML report")
	}
	if !strings.Contains(html, "No cryptographic findings detected.") {
		t.Fatalf("expected clean zero-findings prose")
	}
}
