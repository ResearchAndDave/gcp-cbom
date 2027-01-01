package catalog

import (
	"testing"

	cdx "github.com/CycloneDX/cyclonedx-go"
	"pgregory.net/rapid"
)

func validQuantumStatus(s string) bool {
	switch s {
	case QuantumStatusSafe, QuantumStatusVulnerable, QuantumStatusWeak, QuantumStatusUnknown:
		return true
	default:
		return false
	}
}

func validCNSA2Status(s string) bool {
	switch s {
	case CNSA2StatusCompliant, CNSA2StatusNonCompliant, CNSA2StatusUnknown:
		return true
	default:
		return false
	}
}

func TestPropWorstQuantumStatusLattice(t *testing.T) {
	states := []string{"", QuantumStatusUnknown, QuantumStatusSafe, QuantumStatusVulnerable, QuantumStatusWeak}
	gen := rapid.SampledFrom(states)

	rapid.Check(t, func(t *rapid.T) {
		a := gen.Draw(t, "a")
		b := gen.Draw(t, "b")
		c := gen.Draw(t, "c")

		// Idempotent (for all canonical statuses)
		if a != "" && WorstQuantumStatus(a, a) != a {
			t.Fatalf("not idempotent on %q: got %q", a, WorstQuantumStatus(a, a))
		}
		// Commutative
		if WorstQuantumStatus(a, b) != WorstQuantumStatus(b, a) {
			t.Fatalf("not commutative on (%q, %q)", a, b)
		}
		// Associative
		lhs := WorstQuantumStatus(WorstQuantumStatus(a, b), c)
		rhs := WorstQuantumStatus(a, WorstQuantumStatus(b, c))
		if lhs != rhs {
			t.Fatalf("not associative on (%q, %q, %q): %q vs %q", a, b, c, lhs, rhs)
		}
		// Identity ""
		if a != "" && WorstQuantumStatus(a, "") != a {
			t.Fatalf("empty string not identity on %q: got %q", a, WorstQuantumStatus(a, ""))
		}
		// Top absorption
		if WorstQuantumStatus(QuantumStatusWeak, a) != QuantumStatusWeak {
			t.Fatalf("Weak failed absorption on %q", a)
		}
	})
}

func TestPropWorstCNSA2StatusLattice(t *testing.T) {
	states := []string{"", CNSA2StatusUnknown, CNSA2StatusCompliant, CNSA2StatusNonCompliant}
	gen := rapid.SampledFrom(states)

	rapid.Check(t, func(t *rapid.T) {
		a := gen.Draw(t, "a")
		b := gen.Draw(t, "b")
		c := gen.Draw(t, "c")

		if a != "" && WorstCNSA2Status(a, a) != a {
			t.Fatalf("not idempotent on %q", a)
		}
		if WorstCNSA2Status(a, b) != WorstCNSA2Status(b, a) {
			t.Fatalf("not commutative on (%q, %q)", a, b)
		}
		lhs := WorstCNSA2Status(WorstCNSA2Status(a, b), c)
		rhs := WorstCNSA2Status(a, WorstCNSA2Status(b, c))
		if lhs != rhs {
			t.Fatalf("not associative on (%q, %q, %q): %q vs %q", a, b, c, lhs, rhs)
		}
		if a != "" && WorstCNSA2Status(a, "") != a {
			t.Fatalf("empty string not identity on %q", a)
		}
		if WorstCNSA2Status(CNSA2StatusNonCompliant, a) != CNSA2StatusNonCompliant {
			t.Fatalf("NonCompliant failed absorption on %q", a)
		}
	})
}

func TestPropClassifyCryptoComponentInvariants(t *testing.T) {
	assetTypes := []cdx.CryptoAssetType{
		cdx.CryptoAssetTypeAlgorithm,
		cdx.CryptoAssetTypeProtocol,
		cdx.CryptoAssetTypeCertificate,
		cdx.CryptoAssetTypeRelatedCryptoMaterial,
		"",
	}
	names := []string{
		"AES-256-GCM", "AES-128-CBC", "ML-KEM-1024", "ML-KEM-768", "ML-DSA-87",
		"ML-DSA-65", "RSA-2048", "RSA-1024", "RSA-4096-SHA512", "ECDSA-P256",
		"ECDSA-P192", "DSA-2048", "MD5", "SHA-1", "DES-ECB", "RC4", "UNKNOWN-ALG",
	}
	modes := []cdx.CryptoAlgorithmMode{
		"", cdx.CryptoAlgorithmModeGCM, cdx.CryptoAlgorithmModeCBC, cdx.CryptoAlgorithmModeECB,
	}
	protocols := []cdx.CryptoProtocolType{
		"", cdx.CryptoProtocolTypeTLS, cdx.CryptoProtocolTypeIKE, cdx.CryptoProtocolTypeSSH,
	}
	versions := []string{"", "1", "1.0", "1.1", "1.2", "1.3", "2", "SSLv3"}

	rapid.Check(t, func(t *rapid.T) {
		at := rapid.SampledFrom(assetTypes).Draw(t, "assetType")
		name := rapid.SampledFrom(names).Draw(t, "name")
		mode := rapid.SampledFrom(modes).Draw(t, "mode")
		oid := rapid.SampledFrom([]string{"", "1.2.840.113549.2.5", "2.16.840.1.101.3.4.1.46", "1.2.840.113549.1.1.11"}).Draw(t, "oid")
		param := rapid.SampledFrom([]string{"", "128", "192", "256", "1024", "2048", "4096"}).Draw(t, "param")
		family := rapid.SampledFrom([]string{"", "AES", "RSA", "ECDSA", "DSA", "ML-KEM", "ML-DSA"}).Draw(t, "family")
		proto := rapid.SampledFrom(protocols).Draw(t, "proto")
		ver := rapid.SampledFrom(versions).Draw(t, "ver")

		comp := cdx.Component{
			Name: name,
			Type: cdx.ComponentTypeCryptographicAsset,
			CryptoProperties: &cdx.CryptoProperties{
				AssetType: at,
				OID:       oid,
				AlgorithmProperties: &cdx.CryptoAlgorithmProperties{
					AlgorithmFamily:        family,
					ParameterSetIdentifier: param,
					Mode:                   mode,
				},
				ProtocolProperties: &cdx.CryptoProtocolProperties{
					Type:    proto,
					Version: ver,
				},
			},
		}

		q, c := ClassifyCryptoComponent(comp)
		if !validQuantumStatus(q) {
			t.Fatalf("invalid quantum status %q for %+v", q, comp)
		}
		if !validCNSA2Status(c) {
			t.Fatalf("invalid CNSA2 status %q for %+v", c, comp)
		}
		if c == CNSA2StatusCompliant && q != QuantumStatusSafe {
			t.Fatalf("CNSA2 compliance invariant violated: got (%q, %q) for %+v", q, c, comp)
		}
	})

	// Dedicated check for explicitly broken/weak primitives
	weakNames := rapid.SampledFrom([]string{"MD5", "SHA-1", "DES", "3DES", "RC4", "AES-128-ECB", "RSA-1024", "ECDSA P-192"})
	rapid.Check(t, func(t *rapid.T) {
		n := weakNames.Draw(t, "weak")
		q, c := ClassifyCryptoComponent(cdx.Component{
			Name: n,
			Type: cdx.ComponentTypeCryptographicAsset,
			CryptoProperties: &cdx.CryptoProperties{
				AssetType: cdx.CryptoAssetTypeAlgorithm,
			},
		})
		if q != QuantumStatusWeak || c != CNSA2StatusNonCompliant {
			t.Fatalf("weak primitive %q misclassified as (%q, %q)", n, q, c)
		}
	})
}

func FuzzClassifyCryptoComponent(f *testing.F) {
	f.Add("AES-256-GCM", "AES", "256", "gcm", "2.16.840.1.101.3.4.1.46", "", "", 256, 1)
	f.Add("ML-DSA-87", "ML-DSA", "87", "", "2.16.840.1.101.3.4.3.19", "", "", 256, 5)
	f.Add("RSA-4096-SHA512", "", "", "", "", "", "", 152, 0)
	f.Add("ECDSA-P192", "ECDSA", "192", "", "", "P-192", "", 96, 0)
	f.Add("MD5", "", "", "ecb", "1.2.840.113549.2.5", "", "", 0, 0)
	f.Add("tls-policy", "", "", "", "", "", "1.1", 0, 0)

	f.Fuzz(func(t *testing.T, name, family, param, mode, oid, curve, protoVer string, classical, nist int) {
		if nist < 0 {
			nist = 0
		}
		if classical < 0 {
			classical = 0
		}
		for _, at := range []cdx.CryptoAssetType{cdx.CryptoAssetTypeAlgorithm, cdx.CryptoAssetTypeProtocol, cdx.CryptoAssetTypeCertificate} {
			comp := cdx.Component{
				Name: name,
				Type: cdx.ComponentTypeCryptographicAsset,
				CryptoProperties: &cdx.CryptoProperties{
					AssetType: at,
					OID:       oid,
					AlgorithmProperties: &cdx.CryptoAlgorithmProperties{
						AlgorithmFamily:          family,
						ParameterSetIdentifier:   param,
						Curve:                    curve,
						Mode:                     cdx.CryptoAlgorithmMode(mode),
						ClassicalSecurityLevel:   &classical,
						NistQuantumSecurityLevel: &nist,
					},
					ProtocolProperties: &cdx.CryptoProtocolProperties{
						Type:    cdx.CryptoProtocolTypeTLS,
						Version: protoVer,
						CipherSuites: &[]cdx.CipherSuite{{
							Name: name,
						}},
					},
				},
			}
			q, c := ClassifyCryptoComponent(comp)
			if !validQuantumStatus(q) || !validCNSA2Status(c) {
				t.Fatalf("invalid statuses (%q, %q)", q, c)
			}
			if c == CNSA2StatusCompliant && q != QuantumStatusSafe {
				t.Fatalf("CNSA2 compliance invariant violated: (%q, %q)", q, c)
			}
		}
	})
}
