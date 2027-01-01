package cbom

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
	"time"

	cdx "github.com/CycloneDX/cyclonedx-go"
	"github.com/ResearchAndDave/gcp-cbom/internal/catalog"
	"github.com/santhosh-tekuri/jsonschema/v6"
)

func compileCycloneDX16Schema(t *testing.T) *jsonschema.Schema {
	t.Helper()
	compiler := jsonschema.NewCompiler()
	files := []struct {
		file string
		urls []string
	}{
		{
			file: "spdx.schema.json",
			urls: []string{"spdx.schema.json", "http://cyclonedx.org/schema/spdx.schema.json"},
		},
		{
			file: "jsf-0.82.schemax.json",
			urls: []string{
				"jsf-0.82.schema.json",
				"http://cyclonedx.org/schema/jsf-0.82.schema.json",
				"jsf-0.82.schemax.json",
			},
		},
		{
			file: "bom-1.6.schema.json",
			urls: []string{"bom-1.6.schema.json", CycloneDX16Schema},
		},
	}
	for _, f := range files {
		raw, err := os.ReadFile(filepath.Join("testdata", "schema", f.file))
		if err != nil {
			t.Fatalf("read schema %s: %v", f.file, err)
		}
		doc, err := jsonschema.UnmarshalJSON(bytes.NewReader(raw))
		if err != nil {
			t.Fatalf("unmarshal schema %s: %v", f.file, err)
		}
		for _, u := range f.urls {
			if err := compiler.AddResource(u, doc); err != nil {
				t.Fatalf("register schema %s as %s: %v", f.file, u, err)
			}
		}
	}
	schema, err := compiler.Compile(CycloneDX16Schema)
	if err != nil {
		t.Fatalf("compile CycloneDX 1.6 schema: %v", err)
	}
	return schema
}

func assertValidCycloneDX16(t *testing.T, schema *jsonschema.Schema, bom *cdx.BOM) []byte {
	t.Helper()
	var buf bytes.Buffer
	if err := EncodeJSON(bom, &buf); err != nil {
		t.Fatalf("EncodeJSON: %v", err)
	}
	inst, err := jsonschema.UnmarshalJSON(bytes.NewReader(buf.Bytes()))
	if err != nil {
		t.Fatalf("unmarshal encoded CBOM: %v", err)
	}
	if err := schema.Validate(inst); err != nil {
		t.Fatalf("CycloneDX 1.6 schema validation failed:\n%v\nBOM:\n%s", err, buf.String())
	}
	return buf.Bytes()
}

func TestEncodeJSONConformsToCycloneDX16Schema(t *testing.T) {
	schema := compileCycloneDX16Schema(t)

	b := NewBuilder()
	b.nowFunc = func() time.Time { return time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC) }
	b.serialNumberFunc = func() string { return "urn:uuid:11111111-1111-4111-8111-111111111111" }

	algRef := b.EnsureAlgorithm(catalog.LookupKMSAlgorithm("EC_SIGN_P384_SHA384"))
	mlkemRef := b.EnsureAlgorithm(catalog.LookupKMSAlgorithm("PQ_KEM_ML_KEM_1024"))

	// External component carrying CycloneDX 1.7-only fields that EncodeJSON must strip cleanly.
	b.UpsertComponent(cdx.Component{
		BOMRef: "alg:external-rsa",
		Type:   cdx.ComponentTypeCryptographicAsset,
		Name:   "RSA-2048",
		CryptoProperties: &cdx.CryptoProperties{
			AssetType: cdx.CryptoAssetTypeAlgorithm,
			OID:       "1.2.840.113549.1.1.11",
			AlgorithmProperties: &cdx.CryptoAlgorithmProperties{
				Primitive:              cdx.CryptoPrimitiveSignature,
				AlgorithmFamily:        "RSA",
				EllipticCurve:          "none",
				ParameterSetIdentifier: "2048",
			},
		},
	})

	certRef := "cert:demo"
	b.UpsertComponent(cdx.Component{
		BOMRef: certRef,
		Type:   cdx.ComponentTypeCryptographicAsset,
		Name:   "demo.example.com",
		CryptoProperties: &cdx.CryptoProperties{
			AssetType: cdx.CryptoAssetTypeCertificate,
			CertificateProperties: &cdx.CertificateProperties{
				SubjectName:           "CN=demo.example.com",
				IssuerName:            "CN=Demo CA",
				SerialNumber:          "deadbeef",
				NotValidBefore:        "2026-01-01T00:00:00Z",
				NotValidAfter:         "2027-01-01T00:00:00Z",
				SignatureAlgorithmRef: cdx.BOMReference(algRef),
			},
		},
	})
	b.AddDependency(certRef, algRef)
	b.AddDependency(certRef, mlkemRef)

	bom := b.Build("projects/demo", "test")
	if err := ValidateGraph(bom); err != nil {
		t.Fatalf("ValidateGraph failed: %v", err)
	}

	raw := assertValidCycloneDX16(t, schema, bom)

	// EncodeJSON must not mutate caller structs in-place.
	for _, c := range *bom.Components {
		if c.BOMRef == "alg:external-rsa" && c.CryptoProperties.AlgorithmProperties.AlgorithmFamily != "RSA" {
			t.Fatalf("EncodeJSON mutated caller AlgorithmFamily")
		}
		if c.BOMRef == certRef && c.CryptoProperties.CertificateProperties.SerialNumber != "deadbeef" {
			t.Fatalf("EncodeJSON mutated caller SerialNumber")
		}
	}

	decoded, err := DecodeJSON(bytes.NewReader(raw))
	if err != nil {
		t.Fatalf("DecodeJSON: %v", err)
	}
	if err := ValidateGraph(decoded); err != nil {
		t.Fatalf("ValidateGraph on decoded BOM failed: %v", err)
	}
	for _, c := range *decoded.Components {
		if c.BOMRef == "alg:external-rsa" && GetProperty(c, PropAlgorithmFamily) != "RSA" {
			t.Fatalf("expected %s=RSA after EncodeJSON sanitize, got %q", PropAlgorithmFamily, GetProperty(c, PropAlgorithmFamily))
		}
		if c.BOMRef == certRef && GetProperty(c, PropCertSerialNumber) != "deadbeef" {
			t.Fatalf("expected %s=deadbeef after EncodeJSON sanitize, got %q", PropCertSerialNumber, GetProperty(c, PropCertSerialNumber))
		}
	}
}

func TestMergeConformsToCycloneDX16SchemaAndGraph(t *testing.T) {
	schema := compileCycloneDX16Schema(t)

	b1 := NewBuilder()
	b1.nowFunc = func() time.Time { return time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC) }
	b1.serialNumberFunc = func() string { return "urn:uuid:11111111-1111-4111-8111-111111111111" }
	algRef := b1.EnsureAlgorithm(catalog.LookupKMSAlgorithm("GOOGLE_SYMMETRIC_ENCRYPTION"))
	b1.UpsertComponent(cdx.Component{
		BOMRef: "key:1",
		Type:   cdx.ComponentTypeCryptographicAsset,
		Name:   "kms-key-1",
		CryptoProperties: &cdx.CryptoProperties{
			AssetType: cdx.CryptoAssetTypeRelatedCryptoMaterial,
			RelatedCryptoMaterialProperties: &cdx.RelatedCryptoMaterialProperties{
				Type:         cdx.RelatedCryptoMaterialTypeSecretKey,
				AlgorithmRef: cdx.BOMReference(algRef),
			},
		},
	})
	b1.AddDependency("key:1", algRef)

	b2 := NewBuilder()
	b2.nowFunc = func() time.Time { return time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC) }
	b2.serialNumberFunc = func() string { return "urn:uuid:22222222-2222-4222-8222-222222222222" }
	b2.UpsertComponent(cdx.Component{
		BOMRef: "alg:rsa-2048",
		Type:   cdx.ComponentTypeCryptographicAsset,
		Name:   "RSA-2048",
		CryptoProperties: &cdx.CryptoProperties{
			AssetType: cdx.CryptoAssetTypeAlgorithm,
			AlgorithmProperties: &cdx.CryptoAlgorithmProperties{
				Primitive:              cdx.CryptoPrimitiveSignature,
				AlgorithmFamily:        "RSA",
				ParameterSetIdentifier: "2048",
			},
		},
	})

	merged := Merge([]*cdx.BOM{b1.Build("projects/demo", "test"), b2.Build("projects/demo", "test")}, "projects/demo", "test")
	if err := ValidateGraph(merged); err != nil {
		t.Fatalf("ValidateGraph(merged): %v", err)
	}
	assertValidCycloneDX16(t, schema, merged)
}

func TestValidateGraphRejectsMalformedGraphs(t *testing.T) {
	if err := ValidateGraph(nil); err == nil {
		t.Fatalf("expected error for nil BOM")
	}

	validAlg := cdx.Component{BOMRef: "a", Type: cdx.ComponentTypeCryptographicAsset, Name: "A"}
	validKey := cdx.Component{
		BOMRef: "b",
		Type:   cdx.ComponentTypeCryptographicAsset,
		Name:   "B",
		Properties: &[]cdx.Property{
			{Name: "a", Value: "1"},
			{Name: "b", Value: "2"},
		},
	}

	cases := []struct {
		name string
		bom  *cdx.BOM
	}{
		{
			name: "duplicate bom-ref",
			bom: &cdx.BOM{
				Components: &[]cdx.Component{validAlg, validAlg},
			},
		},
		{
			name: "unsorted components",
			bom: &cdx.BOM{
				Components: &[]cdx.Component{validKey, validAlg},
			},
		},
		{
			name: "unsorted properties",
			bom: &cdx.BOM{
				Components: &[]cdx.Component{{
					BOMRef: "a",
					Name:   "A",
					Properties: &[]cdx.Property{
						{Name: "z", Value: "1"},
						{Name: "a", Value: "2"},
					},
				}},
			},
		},
		{
			name: "dangling dependency source",
			bom: &cdx.BOM{
				Components:   &[]cdx.Component{validAlg},
				Dependencies: &[]cdx.Dependency{{Ref: "missing"}},
			},
		},
		{
			name: "dangling dependency target",
			bom: &cdx.BOM{
				Components:   &[]cdx.Component{validAlg},
				Dependencies: &[]cdx.Dependency{{Ref: "a", Dependencies: &[]string{"missing"}}},
			},
		},
		{
			name: "dangling certificate signatureAlgorithmRef",
			bom: &cdx.BOM{
				Components: &[]cdx.Component{{
					BOMRef: "cert",
					Type:   cdx.ComponentTypeCryptographicAsset,
					Name:   "cert",
					CryptoProperties: &cdx.CryptoProperties{
						AssetType:             cdx.CryptoAssetTypeCertificate,
						CertificateProperties: &cdx.CertificateProperties{SignatureAlgorithmRef: "missing"},
					},
				}},
			},
		},
		{
			name: "dangling material algorithmRef",
			bom: &cdx.BOM{
				Components: &[]cdx.Component{{
					BOMRef: "key",
					Type:   cdx.ComponentTypeCryptographicAsset,
					Name:   "key",
					CryptoProperties: &cdx.CryptoProperties{
						AssetType:                       cdx.CryptoAssetTypeRelatedCryptoMaterial,
						RelatedCryptoMaterialProperties: &cdx.RelatedCryptoMaterialProperties{AlgorithmRef: "missing"},
					},
				}},
			},
		},
		{
			name: "dangling protocol cipherSuite algorithm ref",
			bom: &cdx.BOM{
				Components: &[]cdx.Component{{
					BOMRef: "tls",
					Type:   cdx.ComponentTypeCryptographicAsset,
					Name:   "tls",
					CryptoProperties: &cdx.CryptoProperties{
						AssetType: cdx.CryptoAssetTypeProtocol,
						ProtocolProperties: &cdx.CryptoProtocolProperties{
							CipherSuites: &[]cdx.CipherSuite{{
								Name:       "TLS_DEMO",
								Algorithms: &[]cdx.BOMReference{"missing"},
							}},
						},
					},
				}},
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if err := ValidateGraph(tc.bom); err == nil {
				t.Fatalf("expected ValidateGraph error for %s, got nil", tc.name)
			}
		})
	}
}
