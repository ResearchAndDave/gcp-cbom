package catalog

import (
	"testing"

	cdx "github.com/CycloneDX/cyclonedx-go"
)

func TestLookupKMSAlgorithm(t *testing.T) {
	sym := LookupKMSAlgorithm("GOOGLE_SYMMETRIC_ENCRYPTION")
	if sym.QuantumStatus != QuantumStatusSafe || sym.Primitive != cdx.CryptoPrimitiveAE || sym.NistQuantumSecurityLevel != 1 {
		t.Fatalf("unexpected symmetric spec: %+v", sym)
	}

	rsa := LookupKMSAlgorithm("RSA_SIGN_PSS_2048_SHA256")
	if rsa.QuantumStatus != QuantumStatusVulnerable || rsa.Primitive != cdx.CryptoPrimitiveSignature || rsa.NistQuantumSecurityLevel != 0 {
		t.Fatalf("unexpected RSA spec: %+v", rsa)
	}

	weak := LookupKMSAlgorithm("RSA_DECRYPT_OAEP_2048_SHA1")
	if weak.QuantumStatus != QuantumStatusWeak {
		t.Fatalf("expected SHA1 OAEP to be weak, got %s", weak.QuantumStatus)
	}

	ec := LookupKMSAlgorithm("EC_SIGN_P256_SHA256")
	if ec.QuantumStatus != QuantumStatusVulnerable || ec.Curve != "NIST P-256" {
		t.Fatalf("unexpected EC spec: %+v", ec)
	}

	mldsa := LookupKMSAlgorithm("PQ_SIGN_ML_DSA_65")
	if mldsa.QuantumStatus != QuantumStatusSafe || mldsa.NistQuantumSecurityLevel != 3 || mldsa.OID != "2.16.840.1.101.3.4.3.18" {
		t.Fatalf("unexpected ML-DSA-65 spec: %+v", mldsa)
	}

	mlkem := LookupKMSAlgorithm("ML_KEM_1024")
	if mlkem.QuantumStatus != QuantumStatusSafe || mlkem.Primitive != cdx.CryptoPrimitiveKEM || mlkem.NistQuantumSecurityLevel != 5 {
		t.Fatalf("unexpected ML-KEM-1024 spec: %+v", mlkem)
	}

	xwing := LookupKMSAlgorithm("KEM_XWING")
	if xwing.QuantumStatus != QuantumStatusSafe || xwing.Primitive != cdx.CryptoPrimitiveKEM {
		t.Fatalf("unexpected X-Wing spec: %+v", xwing)
	}

	unk := LookupKMSAlgorithm("FUTURE_ALG_XYZ")
	if unk.QuantumStatus != QuantumStatusUnknown || unk.Primitive != cdx.CryptoPrimitiveUnknown {
		t.Fatalf("unexpected fallback spec: %+v", unk)
	}
}

func TestExpandSSLPolicyCiphers(t *testing.T) {
	restricted := ExpandSSLPolicyCiphers("RESTRICTED", "TLS_1_2", nil, nil)
	if IsLegacyTLS("TLS_1_2", restricted) {
		t.Fatalf("RESTRICTED TLS 1.2 should not be flagged legacy")
	}

	compatible := ExpandSSLPolicyCiphers("COMPATIBLE", "TLS_1_2", nil, nil)
	if !IsLegacyTLS("TLS_1_2", compatible) {
		t.Fatalf("COMPATIBLE profile includes CBC suites and should be flagged legacy")
	}

	implicit := ExpandSSLPolicyCiphers("", "", nil, nil)
	if !IsLegacyTLS("", implicit) {
		t.Fatalf("empty profile/version defaults to COMPATIBLE / TLS 1.0 and should be legacy")
	}
}

func TestCNSA2ReadinessAndTLSPQCKEX(t *testing.T) {
	cases := []struct {
		alg   string
		want  string
		qWant string
	}{
		{"GOOGLE_SYMMETRIC_ENCRYPTION", CNSA2StatusCompliant, QuantumStatusSafe},
		{"AES_256_GCM", CNSA2StatusCompliant, QuantumStatusSafe},
		{"AES_128_GCM", CNSA2StatusNonCompliant, QuantumStatusSafe},
		{"HMAC_SHA256", CNSA2StatusNonCompliant, QuantumStatusSafe},
		{"HMAC_SHA384", CNSA2StatusCompliant, QuantumStatusSafe},
		{"PQ_SIGN_ML_DSA_65", CNSA2StatusNonCompliant, QuantumStatusSafe},
		{"PQ_SIGN_ML_DSA_87", CNSA2StatusCompliant, QuantumStatusSafe},
		{"PQ_SIGN_SLH_DSA_SHA2_256S", CNSA2StatusNonCompliant, QuantumStatusSafe},
		{"ML_KEM_768", CNSA2StatusNonCompliant, QuantumStatusSafe},
		{"ML_KEM_1024", CNSA2StatusCompliant, QuantumStatusSafe},
		{"KEM_XWING", CNSA2StatusNonCompliant, QuantumStatusSafe},
		{"EC_SIGN_P256_SHA256", CNSA2StatusNonCompliant, QuantumStatusVulnerable},
		{"FUTURE_ALG_XYZ", CNSA2StatusUnknown, QuantumStatusUnknown},
	}
	for _, tc := range cases {
		spec := LookupKMSAlgorithm(tc.alg)
		if spec.CNSA2Status != tc.want {
			t.Fatalf("%s CNSA2Status = %q, want %q", tc.alg, spec.CNSA2Status, tc.want)
		}
		if spec.QuantumStatus != tc.qWant {
			t.Fatalf("%s QuantumStatus = %q, want %q", tc.alg, spec.QuantumStatus, tc.qWant)
		}
	}

	hyb := HybridTLSPQCKEXSpec()
	if hyb.BomRef != "alg:x25519-mlkem768" || hyb.QuantumStatus != QuantumStatusSafe || hyb.CNSA2Status != CNSA2StatusNonCompliant {
		t.Fatalf("unexpected HybridTLSPQCKEXSpec: %+v", hyb)
	}

	if got := NormalizePostQuantumKeyExchange(""); got != "DEFAULT" {
		t.Fatalf("empty postQuantumKeyExchange = %q, want DEFAULT", got)
	}
	if got := NormalizePostQuantumKeyExchange("enabled"); got != "ENABLED" {
		t.Fatalf("enabled postQuantumKeyExchange = %q, want ENABLED", got)
	}
	if got := NormalizePostQuantumKeyExchange("deferred"); got != "DEFERRED" {
		t.Fatalf("deferred postQuantumKeyExchange = %q, want DEFERRED", got)
	}
}

func TestClassifyExternalCryptoComponent(t *testing.T) {
	cases := []struct {
		name      string
		comp      cdx.Component
		wantQ     string
		wantCNSA2 string
	}{
		{
			name: "RSA-2048",
			comp: cdx.Component{
				Name: "RSA-2048",
				CryptoProperties: &cdx.CryptoProperties{
					AssetType: cdx.CryptoAssetTypeAlgorithm,
					AlgorithmProperties: &cdx.CryptoAlgorithmProperties{
						AlgorithmFamily:        "RSA",
						ParameterSetIdentifier: "2048",
					},
				},
			},
			wantQ: QuantumStatusVulnerable, wantCNSA2: CNSA2StatusNonCompliant,
		},
		{
			name: "RSA-1024 weak",
			comp: cdx.Component{
				Name: "RSA-1024",
				CryptoProperties: &cdx.CryptoProperties{
					AssetType: cdx.CryptoAssetTypeAlgorithm,
					AlgorithmProperties: &cdx.CryptoAlgorithmProperties{
						AlgorithmFamily:        "RSA",
						ParameterSetIdentifier: "1024",
					},
				},
			},
			wantQ: QuantumStatusWeak, wantCNSA2: CNSA2StatusNonCompliant,
		},
		{
			name: "SHA-1 OID",
			comp: cdx.Component{
				Name: "SHA1",
				CryptoProperties: &cdx.CryptoProperties{
					AssetType: cdx.CryptoAssetTypeAlgorithm,
					OID:       "1.3.14.3.2.26",
				},
			},
			wantQ: QuantumStatusWeak, wantCNSA2: CNSA2StatusNonCompliant,
		},
		{
			name: "SHA-384 OID",
			comp: cdx.Component{
				Name: "SHA-384",
				CryptoProperties: &cdx.CryptoProperties{
					AssetType: cdx.CryptoAssetTypeAlgorithm,
					OID:       "2.16.840.1.101.3.4.2.2",
				},
			},
			wantQ: QuantumStatusSafe, wantCNSA2: CNSA2StatusCompliant,
		},
		{
			name: "AES-256-GCM",
			comp: cdx.Component{
				Name: "AES-256-GCM",
				CryptoProperties: &cdx.CryptoProperties{
					AssetType: cdx.CryptoAssetTypeAlgorithm,
					AlgorithmProperties: &cdx.CryptoAlgorithmProperties{
						AlgorithmFamily:        "AES",
						ParameterSetIdentifier: "256",
						Mode:                   cdx.CryptoAlgorithmModeGCM,
					},
				},
			},
			wantQ: QuantumStatusSafe, wantCNSA2: CNSA2StatusCompliant,
		},
		{
			name: "AES-128-GCM",
			comp: cdx.Component{
				Name: "AES-128-GCM",
				CryptoProperties: &cdx.CryptoProperties{
					AssetType: cdx.CryptoAssetTypeAlgorithm,
					AlgorithmProperties: &cdx.CryptoAlgorithmProperties{
						AlgorithmFamily:        "AES",
						ParameterSetIdentifier: "128",
						Mode:                   cdx.CryptoAlgorithmModeGCM,
					},
				},
			},
			wantQ: QuantumStatusSafe, wantCNSA2: CNSA2StatusNonCompliant,
		},
		{
			name: "ML-DSA-65",
			comp: cdx.Component{
				Name: "ML-DSA-65",
				CryptoProperties: &cdx.CryptoProperties{
					AssetType: cdx.CryptoAssetTypeAlgorithm,
				},
			},
			wantQ: QuantumStatusSafe, wantCNSA2: CNSA2StatusNonCompliant,
		},
		{
			name: "ML-DSA-87",
			comp: cdx.Component{
				Name: "ML-DSA-87",
				CryptoProperties: &cdx.CryptoProperties{
					AssetType: cdx.CryptoAssetTypeAlgorithm,
				},
			},
			wantQ: QuantumStatusSafe, wantCNSA2: CNSA2StatusCompliant,
		},
		{
			name: "ML-KEM-1024",
			comp: cdx.Component{
				Name: "ML-KEM-1024",
				CryptoProperties: &cdx.CryptoProperties{
					AssetType: cdx.CryptoAssetTypeAlgorithm,
				},
			},
			wantQ: QuantumStatusSafe, wantCNSA2: CNSA2StatusCompliant,
		},
		{
			name: "TLS 1.1",
			comp: cdx.Component{
				Name: "nginx-tls",
				CryptoProperties: &cdx.CryptoProperties{
					AssetType: cdx.CryptoAssetTypeProtocol,
					ProtocolProperties: &cdx.CryptoProtocolProperties{
						Type:    cdx.CryptoProtocolTypeTLS,
						Version: "1.1",
					},
				},
			},
			wantQ: QuantumStatusWeak, wantCNSA2: CNSA2StatusNonCompliant,
		},
		{
			name: "TLS 1.3 classical",
			comp: cdx.Component{
				Name: "openssl-tls",
				CryptoProperties: &cdx.CryptoProperties{
					AssetType: cdx.CryptoAssetTypeProtocol,
					ProtocolProperties: &cdx.CryptoProtocolProperties{
						Type:    cdx.CryptoProtocolTypeTLS,
						Version: "1.3",
					},
				},
			},
			wantQ: QuantumStatusVulnerable, wantCNSA2: CNSA2StatusNonCompliant,
		},
		{
			name: "RSA-4096-SHA512 without param not misclassified as 512-bit",
			comp: cdx.Component{
				Name: "RSA-4096-SHA512",
				CryptoProperties: &cdx.CryptoProperties{
					AssetType: cdx.CryptoAssetTypeAlgorithm,
				},
			},
			wantQ: QuantumStatusVulnerable, wantCNSA2: CNSA2StatusNonCompliant,
		},
		{
			name: "ECDSA P-192 weak",
			comp: cdx.Component{
				Name: "ECDSA secp192r1",
				CryptoProperties: &cdx.CryptoProperties{
					AssetType: cdx.CryptoAssetTypeAlgorithm,
					AlgorithmProperties: &cdx.CryptoAlgorithmProperties{
						Curve: "P-192",
					},
				},
			},
			wantQ: QuantumStatusWeak, wantCNSA2: CNSA2StatusNonCompliant,
		},
		{
			name: "gcp:cbom:algorithm-family DSA fallback",
			comp: cdx.Component{
				Name: "legacy-sig",
				CryptoProperties: &cdx.CryptoProperties{
					AssetType: cdx.CryptoAssetTypeAlgorithm,
				},
				Properties: &[]cdx.Property{
					{Name: "gcp:cbom:algorithm-family", Value: "DSA"},
				},
			},
			wantQ: QuantumStatusWeak, wantCNSA2: CNSA2StatusNonCompliant,
		},
	}

	for _, tc := range cases {
		gotQ, gotC := ClassifyCryptoComponent(tc.comp)
		if gotQ != tc.wantQ || gotC != tc.wantCNSA2 {
			t.Fatalf("%s: got (%q, %q), want (%q, %q)", tc.name, gotQ, gotC, tc.wantQ, tc.wantCNSA2)
		}
	}
}
