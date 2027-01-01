package cbom

import (
	"bytes"
	"testing"
	"time"

	cdx "github.com/CycloneDX/cyclonedx-go"
	"github.com/ResearchAndDave/gcp-cbom/internal/catalog"
	"pgregory.net/rapid"
)

func TestPropBuilderOrderInvarianceAndGraphValidity(t *testing.T) {
	schema := compileCycloneDX16Schema(t)
	fixedTime := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	algNames := []string{
		"GOOGLE_SYMMETRIC_ENCRYPTION",
		"AES_128_GCM",
		"RSA_SIGN_PSS_2048_SHA256",
		"EC_SIGN_P384_SHA384",
		"PQ_SIGN_ML_DSA_65",
		"ML_KEM_1024",
	}

	rapid.Check(t, func(rt *rapid.T) {
		nKeys := rapid.IntRange(1, 6).Draw(rt, "nKeys")
		pickedAlgs := rapid.SliceOfN(rapid.SampledFrom(algNames), 1, len(algNames)).Draw(rt, "algs")

		type item struct {
			ref    string
			algKey string
		}
		items := make([]item, nKeys)
		for i := range items {
			items[i] = item{
				ref:    rapid.StringMatching(`key-[a-z0-9]{1,8}`).Draw(rt, "keyRef") + "-" + string(rune('a'+i)),
				algKey: pickedAlgs[i%len(pickedAlgs)],
			}
		}
		perm := rapid.Permutation(items).Draw(rt, "perm")

		buildFor := func(seq []item) ([]byte, *cdx.BOM) {
			b := NewBuilder()
			b.nowFunc = func() time.Time { return fixedTime }
			b.serialNumberFunc = func() string { return "urn:uuid:00000000-0000-4000-8000-000000000099" }
			for _, it := range seq {
				spec := catalog.LookupKMSAlgorithm(it.algKey)
				algRef := b.EnsureAlgorithm(spec)
				b.UpsertComponent(cdx.Component{
					BOMRef: it.ref,
					Type:   cdx.ComponentTypeCryptographicAsset,
					Name:   it.ref,
					CryptoProperties: &cdx.CryptoProperties{
						AssetType: cdx.CryptoAssetTypeRelatedCryptoMaterial,
						RelatedCryptoMaterialProperties: &cdx.RelatedCryptoMaterialProperties{
							Type:         cdx.RelatedCryptoMaterialTypeSecretKey,
							AlgorithmRef: cdx.BOMReference(algRef),
						},
					},
					Properties: &[]cdx.Property{
						{Name: PropQuantumStatus, Value: spec.QuantumStatus},
						{Name: PropCNSA2Status, Value: spec.CNSA2Status},
					},
				})
				b.AddDependency(it.ref, algRef)
			}
			bom := b.Build("projects/prop-test", "dev")
			var buf bytes.Buffer
			if err := EncodeJSON(bom, &buf); err != nil {
				rt.Fatalf("EncodeJSON: %v", err)
			}
			return buf.Bytes(), bom
		}

		b1, bom1 := buildFor(items)
		b2, bom2 := buildFor(perm)

		if !bytes.Equal(b1, b2) {
			rt.Fatalf("Builder output not order-invariant:\n%s\nvs\n%s", string(b1), string(b2))
		}
		if err := ValidateGraph(bom1); err != nil {
			rt.Fatalf("ValidateGraph(bom1): %v", err)
		}
		if err := ValidateGraph(bom2); err != nil {
			rt.Fatalf("ValidateGraph(bom2): %v", err)
		}
		assertValidCycloneDX16(t, schema, bom1)
	})
}

func TestPropMergeFixedPointAndGraphValidity(t *testing.T) {
	schema := compileCycloneDX16Schema(t)
	algNames := []string{"MD5", "RSA-2048", "AES-256-GCM", "ML-KEM-1024"}

	rapid.Check(t, func(rt *rapid.T) {
		algAName := rapid.SampledFrom(algNames).Draw(rt, "algA")
		algBName := rapid.SampledFrom(algNames).Draw(rt, "algB")
		withCycle := rapid.Bool().Draw(rt, "withCycle")

		// BOM A: external algorithm components (unlabelled) + 2-hop cert -> key -> algA
		bomA := &cdx.BOM{
			BOMFormat:   cdx.BOMFormat,
			SpecVersion: cdx.SpecVersion1_6,
			Components: &[]cdx.Component{
				{
					BOMRef: "alg:a",
					Type:   cdx.ComponentTypeCryptographicAsset,
					Name:   algAName,
					CryptoProperties: &cdx.CryptoProperties{
						AssetType: cdx.CryptoAssetTypeAlgorithm,
					},
				},
				{
					BOMRef: "key:hop1",
					Type:   cdx.ComponentTypeCryptographicAsset,
					Name:   "key-hop1",
					CryptoProperties: &cdx.CryptoProperties{
						AssetType: cdx.CryptoAssetTypeRelatedCryptoMaterial,
						RelatedCryptoMaterialProperties: &cdx.RelatedCryptoMaterialProperties{
							Type:         cdx.RelatedCryptoMaterialTypePrivateKey,
							AlgorithmRef: "alg:a",
						},
					},
				},
				{
					BOMRef: "cert:hop2",
					Type:   cdx.ComponentTypeCryptographicAsset,
					Name:   "cert-hop2",
					CryptoProperties: &cdx.CryptoProperties{
						AssetType: cdx.CryptoAssetTypeCertificate,
						CertificateProperties: &cdx.CertificateProperties{
							SubjectName:         "CN=hop2",
							NotValidAfter:       "2030-01-01T00:00:00Z",
							SubjectPublicKeyRef: "key:hop1",
						},
					},
				},
			},
			Dependencies: &[]cdx.Dependency{
				{Ref: "cert:hop2", Dependencies: &[]string{"key:hop1"}},
				{Ref: "key:hop1", Dependencies: &[]string{"alg:a"}},
			},
		}

		// BOM B: second unlabelled algorithm referenced from key:hop1 too (plus optional cycle cert <-> key)
		bomB := &cdx.BOM{
			BOMFormat:   cdx.BOMFormat,
			SpecVersion: cdx.SpecVersion1_6,
			Components: &[]cdx.Component{
				{
					BOMRef: "alg:b",
					Type:   cdx.ComponentTypeCryptographicAsset,
					Name:   algBName,
					CryptoProperties: &cdx.CryptoProperties{
						AssetType: cdx.CryptoAssetTypeAlgorithm,
					},
				},
			},
			Dependencies: &[]cdx.Dependency{
				{Ref: "key:hop1", Dependencies: &[]string{"alg:b"}},
			},
		}
		if withCycle {
			*bomB.Dependencies = append(*bomB.Dependencies, cdx.Dependency{
				Ref:          "key:hop1",
				Dependencies: &[]string{"cert:hop2"},
			})
		}

		m1 := Merge([]*cdx.BOM{bomA, bomB}, "projects/prop-merge", "dev")
		m2 := Merge([]*cdx.BOM{bomB, bomA}, "projects/prop-merge", "dev")

		if err := ValidateGraph(m1); err != nil {
			rt.Fatalf("ValidateGraph(m1): %v", err)
		}
		if err := ValidateGraph(m2); err != nil {
			rt.Fatalf("ValidateGraph(m2): %v", err)
		}
		assertValidCycloneDX16(t, schema, m1)

		statusOf := func(b *cdx.BOM, ref string) (string, string) {
			for _, c := range *b.Components {
				if c.BOMRef == ref {
					return GetProperty(c, PropQuantumStatus), GetProperty(c, PropCNSA2Status)
				}
			}
			return "", ""
		}

		for _, ref := range []string{"alg:a", "alg:b", "key:hop1", "cert:hop2"} {
			q1, c1 := statusOf(m1, ref)
			q2, c2 := statusOf(m2, ref)
			if q1 != q2 || c1 != c2 {
				rt.Fatalf("merge order affected %s status: (%q,%q) vs (%q,%q)", ref, q1, c1, q2, c2)
			}
		}

		// Verify 2-hop cert:hop2 converges to worst status of alg:a and alg:b
		qa, ca := statusOf(m1, "alg:a")
		qb, cb := statusOf(m1, "alg:b")
		wantQ := catalog.WorstQuantumStatus(qa, qb)
		wantC := catalog.WorstCNSA2Status(ca, cb)
		gotQ, gotC := statusOf(m1, "cert:hop2")
		if gotQ != wantQ || gotC != wantC {
			rt.Fatalf("2-hop cert propagation mismatch: got (%q,%q), want (%q,%q)", gotQ, gotC, wantQ, wantC)
		}
	})
}
