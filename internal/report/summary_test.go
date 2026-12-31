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

func TestSummarizeByProjectAndFormatText(t *testing.T) {
	b := cbom.NewBuilder()
	b.EnsureAlgorithm(catalog.LookupKMSAlgorithm("EC_SIGN_P256_SHA256"))
	b.UpsertComponent(cdx.Component{
		BOMRef: "//cloudkms.googleapis.com/projects/proj-a/locations/us/keyRings/r/cryptoKeys/k/cryptoKeyVersions/1",
		Type:   cdx.ComponentTypeCryptographicAsset,
		Name:   "k/v1",
		CryptoProperties: &cdx.CryptoProperties{
			AssetType: cdx.CryptoAssetTypeRelatedCryptoMaterial,
			RelatedCryptoMaterialProperties: &cdx.RelatedCryptoMaterialProperties{
				Type:  cdx.RelatedCryptoMaterialTypePrivateKey,
				State: cdx.CryptoKeyStateActive,
			},
		},
		Properties: &[]cdx.Property{
			{Name: cbom.PropAssetType, Value: "cloudkms.googleapis.com/CryptoKeyVersion"},
			{Name: cbom.PropQuantumStatus, Value: catalog.QuantumStatusVulnerable},
			{Name: "gcp:kms:algorithm", Value: "EC_SIGN_P256_SHA256"},
			{Name: "gcp:project", Value: "proj-a"},
		},
	})
	b.UpsertComponent(cdx.Component{
		BOMRef: "//compute.googleapis.com/projects/proj-b/regions/us/vpnTunnels/t1",
		Type:   cdx.ComponentTypeCryptographicAsset,
		Name:   "t1",
		CryptoProperties: &cdx.CryptoProperties{
			AssetType: cdx.CryptoAssetTypeProtocol,
			ProtocolProperties: &cdx.CryptoProtocolProperties{
				Type:    cdx.CryptoProtocolTypeIKE,
				Version: "1",
			},
		},
		Properties: &[]cdx.Property{
			{Name: cbom.PropAssetType, Value: "compute.googleapis.com/VpnTunnel"},
			{Name: cbom.PropQuantumStatus, Value: catalog.QuantumStatusWeak},
			{Name: "gcp:project", Value: "proj-b"},
		},
	})
	b.UpsertComponent(cdx.Component{
		BOMRef: "//sqladmin.googleapis.com/projects/proj-b/instances/pg1#tls",
		Type:   cdx.ComponentTypeCryptographicAsset,
		Name:   "pg1 (Cloud SQL TLS)",
		CryptoProperties: &cdx.CryptoProperties{
			AssetType: cdx.CryptoAssetTypeProtocol,
			ProtocolProperties: &cdx.CryptoProtocolProperties{
				Type: cdx.CryptoProtocolTypeTLS,
			},
		},
		Properties: &[]cdx.Property{
			{Name: cbom.PropAssetType, Value: "sqladmin.googleapis.com/Instance"},
			{Name: cbom.PropQuantumStatus, Value: catalog.QuantumStatusWeak},
			{Name: "gcp:sql:tls-enforced", Value: "false"},
			{Name: "gcp:sql:ssl-mode", Value: "ALLOW_UNENCRYPTED_AND_ENCRYPTED"},
			{Name: "gcp:project", Value: "proj-b"},
		},
	})
	b.UpsertComponent(cdx.Component{
		BOMRef: "//networksecurity.googleapis.com/projects/proj-a/locations/global/serverTlsPolicies/sp1",
		Type:   cdx.ComponentTypeCryptographicAsset,
		Name:   "sp1",
		CryptoProperties: &cdx.CryptoProperties{
			AssetType: cdx.CryptoAssetTypeProtocol,
			ProtocolProperties: &cdx.CryptoProtocolProperties{
				Type: cdx.CryptoProtocolTypeTLS,
			},
		},
		Properties: &[]cdx.Property{
			{Name: cbom.PropAssetType, Value: "networksecurity.googleapis.com/ServerTlsPolicy"},
			{Name: cbom.PropQuantumStatus, Value: catalog.QuantumStatusWeak},
			{Name: "gcp:tls:allow-open", Value: "true"},
			{Name: "gcp:project", Value: "proj-a"},
		},
	})

	bom := b.Build("organizations/999", "test")
	sum := Summarize(bom)
	sum.ScanStats = &source.FetchStats{Scanned: 10, Kept: 4, Filtered: 6, Files: 2}

	if !sum.HasWeakOrDeprecated() || !sum.HasVulnerableOrWeak() {
		t.Fatalf("expected weak & vulnerable gates to trigger")
	}
	if len(sum.ByProject) != 2 {
		t.Fatalf("expected 2 project summaries, got %d", len(sum.ByProject))
	}
	if sum.ByProject[0].Project != "proj-a" || sum.ByProject[0].QuantumVulnerable != 1 || sum.ByProject[0].WeakOrDeprecated != 1 || sum.ByProject[0].Findings != 2 {
		t.Fatalf("unexpected proj-a summary: %+v", sum.ByProject[0])
	}
	if sum.ByProject[1].Project != "proj-b" || sum.ByProject[1].WeakOrDeprecated != 2 || sum.ByProject[1].Findings != 2 {
		t.Fatalf("unexpected proj-b summary: %+v", sum.ByProject[1])
	}

	var buf bytes.Buffer
	FormatText(sum, &buf)
	out := buf.String()
	for _, want := range []string{
		"Assets scanned:        10 across 2 file(s) (kept: 4, filtered non-CMEK: 6)",
		"Breakdown by GCP Project:",
		"proj-a",
		"proj-b",
		"project:  proj-b",
		"Unenforced Cloud SQL TLS",
		"Permissive ServerTlsPolicy",
		"CNSA 2.0 Readiness (NSA PP-26-4956):",
		"non-compliant:",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("expected summary output to contain %q:\n%s", want, out)
		}
	}
}

func TestNSAPP264956FindingsAndCNSA2Gate(t *testing.T) {
	b := cbom.NewBuilder()
	b.UpsertComponent(cdx.Component{
		BOMRef: "//compute.googleapis.com/projects/proj-a/global/sslPolicies/deferred-tls13",
		Type:   cdx.ComponentTypeCryptographicAsset,
		Name:   "deferred-tls13",
		CryptoProperties: &cdx.CryptoProperties{
			AssetType: cdx.CryptoAssetTypeProtocol,
			ProtocolProperties: &cdx.CryptoProtocolProperties{
				Type:    cdx.CryptoProtocolTypeTLS,
				Version: "1.3",
			},
		},
		Properties: &[]cdx.Property{
			{Name: cbom.PropAssetType, Value: "compute.googleapis.com/SslPolicy"},
			{Name: cbom.PropQuantumStatus, Value: catalog.QuantumStatusVulnerable},
			{Name: cbom.PropCNSA2Status, Value: catalog.CNSA2StatusNonCompliant},
			{Name: "gcp:tls:profile", Value: "RESTRICTED"},
			{Name: "gcp:tls:post-quantum-key-exchange", Value: "DEFERRED"},
			{Name: "gcp:project", Value: "proj-a"},
		},
	})
	b.UpsertComponent(cdx.Component{
		BOMRef: "//compute.googleapis.com/projects/proj-a/global/sslPolicies/classical-tls12",
		Type:   cdx.ComponentTypeCryptographicAsset,
		Name:   "classical-tls12",
		CryptoProperties: &cdx.CryptoProperties{
			AssetType: cdx.CryptoAssetTypeProtocol,
			ProtocolProperties: &cdx.CryptoProtocolProperties{
				Type:    cdx.CryptoProtocolTypeTLS,
				Version: "1.2",
			},
		},
		Properties: &[]cdx.Property{
			{Name: cbom.PropAssetType, Value: "compute.googleapis.com/SslPolicy"},
			{Name: cbom.PropQuantumStatus, Value: catalog.QuantumStatusVulnerable},
			{Name: cbom.PropCNSA2Status, Value: catalog.CNSA2StatusNonCompliant},
			{Name: "gcp:tls:profile", Value: "RESTRICTED"},
			{Name: "gcp:tls:post-quantum-key-exchange", Value: "ENABLED"},
			{Name: "gcp:project", Value: "proj-a"},
		},
	})
	b.UpsertComponent(cdx.Component{
		BOMRef: "//privateca.googleapis.com/projects/proj-a/locations/us/caPools/p/certificateAuthorities/ca1",
		Type:   cdx.ComponentTypeCryptographicAsset,
		Name:   "ca1",
		CryptoProperties: &cdx.CryptoProperties{
			AssetType: cdx.CryptoAssetTypeCertificate,
		},
		Properties: &[]cdx.Property{
			{Name: cbom.PropAssetType, Value: "privateca.googleapis.com/CertificateAuthority"},
			{Name: cbom.PropQuantumStatus, Value: catalog.QuantumStatusVulnerable},
			{Name: cbom.PropCNSA2Status, Value: catalog.CNSA2StatusNonCompliant},
			{Name: "gcp:project", Value: "proj-a"},
		},
	})
	b.UpsertComponent(cdx.Component{
		BOMRef: "//compute.googleapis.com/projects/proj-a/global/sslCertificates/cert1",
		Type:   cdx.ComponentTypeCryptographicAsset,
		Name:   "cert1",
		CryptoProperties: &cdx.CryptoProperties{
			AssetType: cdx.CryptoAssetTypeCertificate,
		},
		Properties: &[]cdx.Property{
			{Name: cbom.PropAssetType, Value: "compute.googleapis.com/SslCertificate"},
			{Name: cbom.PropQuantumStatus, Value: catalog.QuantumStatusVulnerable},
			{Name: cbom.PropCNSA2Status, Value: catalog.CNSA2StatusNonCompliant},
			{Name: "gcp:project", Value: "proj-a"},
		},
	})
	b.UpsertComponent(cdx.Component{
		BOMRef: "//cloudkms.googleapis.com/projects/proj-a/locations/us/keyRings/r/cryptoKeys/k65/cryptoKeyVersions/1",
		Type:   cdx.ComponentTypeCryptographicAsset,
		Name:   "k65/v1",
		CryptoProperties: &cdx.CryptoProperties{
			AssetType: cdx.CryptoAssetTypeRelatedCryptoMaterial,
			RelatedCryptoMaterialProperties: &cdx.RelatedCryptoMaterialProperties{
				Type:  cdx.RelatedCryptoMaterialTypePrivateKey,
				State: cdx.CryptoKeyStateActive,
			},
		},
		Properties: &[]cdx.Property{
			{Name: cbom.PropAssetType, Value: "cloudkms.googleapis.com/CryptoKeyVersion"},
			{Name: cbom.PropQuantumStatus, Value: catalog.QuantumStatusSafe},
			{Name: cbom.PropCNSA2Status, Value: catalog.CNSA2StatusNonCompliant},
			{Name: "gcp:kms:algorithm", Value: "PQ_SIGN_ML_DSA_65"},
			{Name: "gcp:project", Value: "proj-a"},
		},
	})

	sum := Summarize(b.Build("projects/proj-a", "test"))
	if !sum.HasNonCNSA2() {
		t.Fatalf("expected HasNonCNSA2 to be true")
	}
	if sum.CNSA2NonCompliant != 5 || sum.CNSA2Compliant != 0 {
		t.Fatalf("unexpected CNSA2 counts: %+v", sum)
	}

	gotCats := make(map[string]string)
	for _, f := range sum.Findings {
		gotCats[f.Category] = f.Severity
	}
	wantCats := map[string]string{
		"PQC Key Exchange Deferred": "HIGH",
		"TLS 1.3 Not Enforced":      "MEDIUM",
		"PQC CA Migration":          "MEDIUM",
		"PQC Certificate Migration": "LOW",
		"CNSA 2.0 Parameter Gap":    "LOW",
	}
	for cat, sev := range wantCats {
		if gotCats[cat] != sev {
			t.Fatalf("expected finding %q (%s), got map %+v", cat, sev, gotCats)
		}
	}
}
