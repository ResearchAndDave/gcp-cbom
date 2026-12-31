package catalog

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/x509"
	"fmt"
	"strings"

	cdx "github.com/CycloneDX/cyclonedx-go"
)

const (
	QuantumStatusSafe       = "quantum-safe"
	QuantumStatusVulnerable = "quantum-vulnerable"
	QuantumStatusWeak       = "weak-or-deprecated"
	QuantumStatusUnknown    = "unknown"

	CNSA2StatusCompliant    = "compliant"
	CNSA2StatusNonCompliant = "non-compliant"
	CNSA2StatusUnknown      = "unknown"
)

// AlgorithmSpec holds normalized CycloneDX 1.6 algorithm metadata and PQC risk status.
type AlgorithmSpec struct {
	BomRef                   string
	Name                     string
	OID                      string
	Primitive                cdx.CryptoPrimitive
	ParameterSetIdentifier   string
	AlgorithmFamily          string
	Curve                    string
	Mode                     cdx.CryptoAlgorithmMode
	Padding                  cdx.CryptoPadding
	CryptoFunctions          []cdx.CryptoFunction
	ClassicalSecurityLevel   int
	NistQuantumSecurityLevel int
	QuantumStatus            string
	CNSA2Status              string
	IsAsymmetric             bool
}

var kmsAlgorithmTable = map[string]AlgorithmSpec{
	// Symmetric encryption
	"GOOGLE_SYMMETRIC_ENCRYPTION": {
		BomRef: "alg:aes-256-gcm", Name: "AES-256-GCM", OID: "2.16.840.1.101.3.4.1.46",
		Primitive: cdx.CryptoPrimitiveAE, AlgorithmFamily: "AES", ParameterSetIdentifier: "256",
		Mode: cdx.CryptoAlgorithmModeGCM, Padding: cdx.CryptoPaddingRaw,
		CryptoFunctions:        []cdx.CryptoFunction{cdx.CryptoFunctionEncrypt, cdx.CryptoFunctionDecrypt},
		ClassicalSecurityLevel: 256, NistQuantumSecurityLevel: 1, QuantumStatus: QuantumStatusSafe, CNSA2Status: CNSA2StatusCompliant,
	},
	"AES_256_GCM": {
		BomRef: "alg:aes-256-gcm", Name: "AES-256-GCM", OID: "2.16.840.1.101.3.4.1.46",
		Primitive: cdx.CryptoPrimitiveAE, AlgorithmFamily: "AES", ParameterSetIdentifier: "256",
		Mode: cdx.CryptoAlgorithmModeGCM, Padding: cdx.CryptoPaddingRaw,
		CryptoFunctions:        []cdx.CryptoFunction{cdx.CryptoFunctionEncrypt, cdx.CryptoFunctionDecrypt},
		ClassicalSecurityLevel: 256, NistQuantumSecurityLevel: 1, QuantumStatus: QuantumStatusSafe, CNSA2Status: CNSA2StatusCompliant,
	},
	"AES_128_GCM": {
		BomRef: "alg:aes-128-gcm", Name: "AES-128-GCM", OID: "2.16.840.1.101.3.4.1.6",
		Primitive: cdx.CryptoPrimitiveAE, AlgorithmFamily: "AES", ParameterSetIdentifier: "128",
		Mode: cdx.CryptoAlgorithmModeGCM, Padding: cdx.CryptoPaddingRaw,
		CryptoFunctions:        []cdx.CryptoFunction{cdx.CryptoFunctionEncrypt, cdx.CryptoFunctionDecrypt},
		ClassicalSecurityLevel: 128, NistQuantumSecurityLevel: 0, QuantumStatus: QuantumStatusSafe, CNSA2Status: CNSA2StatusNonCompliant,
	},
	"AES_256_CBC": {
		BomRef: "alg:aes-256-cbc", Name: "AES-256-CBC", OID: "2.16.840.1.101.3.4.1.42",
		Primitive: cdx.CryptoPrimitiveBlockCipher, AlgorithmFamily: "AES", ParameterSetIdentifier: "256",
		Mode: cdx.CryptoAlgorithmModeCBC, Padding: cdx.CryptoPaddingPKCS7,
		CryptoFunctions:        []cdx.CryptoFunction{cdx.CryptoFunctionEncrypt, cdx.CryptoFunctionDecrypt},
		ClassicalSecurityLevel: 256, NistQuantumSecurityLevel: 1, QuantumStatus: QuantumStatusSafe, CNSA2Status: CNSA2StatusCompliant,
	},
	"AES_128_CBC": {
		BomRef: "alg:aes-128-cbc", Name: "AES-128-CBC", OID: "2.16.840.1.101.3.4.1.2",
		Primitive: cdx.CryptoPrimitiveBlockCipher, AlgorithmFamily: "AES", ParameterSetIdentifier: "128",
		Mode: cdx.CryptoAlgorithmModeCBC, Padding: cdx.CryptoPaddingPKCS7,
		CryptoFunctions:        []cdx.CryptoFunction{cdx.CryptoFunctionEncrypt, cdx.CryptoFunctionDecrypt},
		ClassicalSecurityLevel: 128, NistQuantumSecurityLevel: 0, QuantumStatus: QuantumStatusSafe, CNSA2Status: CNSA2StatusNonCompliant,
	},
	"AES_256_CTR": {
		BomRef: "alg:aes-256-ctr", Name: "AES-256-CTR",
		Primitive: cdx.CryptoPrimitiveBlockCipher, AlgorithmFamily: "AES", ParameterSetIdentifier: "256",
		Mode: cdx.CryptoAlgorithmModeCTR, Padding: cdx.CryptoPaddingRaw,
		CryptoFunctions:        []cdx.CryptoFunction{cdx.CryptoFunctionEncrypt, cdx.CryptoFunctionDecrypt},
		ClassicalSecurityLevel: 256, NistQuantumSecurityLevel: 1, QuantumStatus: QuantumStatusSafe, CNSA2Status: CNSA2StatusCompliant,
	},
	"AES_128_CTR": {
		BomRef: "alg:aes-128-ctr", Name: "AES-128-CTR",
		Primitive: cdx.CryptoPrimitiveBlockCipher, AlgorithmFamily: "AES", ParameterSetIdentifier: "128",
		Mode: cdx.CryptoAlgorithmModeCTR, Padding: cdx.CryptoPaddingRaw,
		CryptoFunctions:        []cdx.CryptoFunction{cdx.CryptoFunctionEncrypt, cdx.CryptoFunctionDecrypt},
		ClassicalSecurityLevel: 128, NistQuantumSecurityLevel: 0, QuantumStatus: QuantumStatusSafe, CNSA2Status: CNSA2StatusNonCompliant,
	},

	// RSA Sign PSS
	"RSA_SIGN_PSS_2048_SHA256": rsaSpec("alg:rsa-pss-2048-sha256", "RSA-PSS-2048-SHA256", "1.2.840.113549.1.1.10", cdx.CryptoPrimitiveSignature, "2048", cdx.CryptoPaddingOther, 112, QuantumStatusVulnerable, true),
	"RSA_SIGN_PSS_3072_SHA256": rsaSpec("alg:rsa-pss-3072-sha256", "RSA-PSS-3072-SHA256", "1.2.840.113549.1.1.10", cdx.CryptoPrimitiveSignature, "3072", cdx.CryptoPaddingOther, 128, QuantumStatusVulnerable, true),
	"RSA_SIGN_PSS_4096_SHA256": rsaSpec("alg:rsa-pss-4096-sha256", "RSA-PSS-4096-SHA256", "1.2.840.113549.1.1.10", cdx.CryptoPrimitiveSignature, "4096", cdx.CryptoPaddingOther, 152, QuantumStatusVulnerable, true),
	"RSA_SIGN_PSS_4096_SHA512": rsaSpec("alg:rsa-pss-4096-sha512", "RSA-PSS-4096-SHA512", "1.2.840.113549.1.1.10", cdx.CryptoPrimitiveSignature, "4096", cdx.CryptoPaddingOther, 152, QuantumStatusVulnerable, true),

	// RSA Sign PKCS#1 v1.5 & Raw
	"RSA_SIGN_PKCS1_2048_SHA256": rsaSpec("alg:rsa-pkcs1-2048-sha256", "RSA-PKCS1-2048-SHA256", "1.2.840.113549.1.1.11", cdx.CryptoPrimitiveSignature, "2048", cdx.CryptoPaddingPKCS1v15, 112, QuantumStatusVulnerable, true),
	"RSA_SIGN_PKCS1_3072_SHA256": rsaSpec("alg:rsa-pkcs1-3072-sha256", "RSA-PKCS1-3072-SHA256", "1.2.840.113549.1.1.11", cdx.CryptoPrimitiveSignature, "3072", cdx.CryptoPaddingPKCS1v15, 128, QuantumStatusVulnerable, true),
	"RSA_SIGN_PKCS1_4096_SHA256": rsaSpec("alg:rsa-pkcs1-4096-sha256", "RSA-PKCS1-4096-SHA256", "1.2.840.113549.1.1.11", cdx.CryptoPrimitiveSignature, "4096", cdx.CryptoPaddingPKCS1v15, 152, QuantumStatusVulnerable, true),
	"RSA_SIGN_PKCS1_4096_SHA512": rsaSpec("alg:rsa-pkcs1-4096-sha512", "RSA-PKCS1-4096-SHA512", "1.2.840.113549.1.1.13", cdx.CryptoPrimitiveSignature, "4096", cdx.CryptoPaddingPKCS1v15, 152, QuantumStatusVulnerable, true),
	"RSA_SIGN_RAW_PKCS1_2048":    rsaSpec("alg:rsa-raw-pkcs1-2048", "RSA-RAW-PKCS1-2048", "1.2.840.113549.1.1.1", cdx.CryptoPrimitiveSignature, "2048", cdx.CryptoPaddingPKCS1v15, 112, QuantumStatusVulnerable, true),
	"RSA_SIGN_RAW_PKCS1_3072":    rsaSpec("alg:rsa-raw-pkcs1-3072", "RSA-RAW-PKCS1-3072", "1.2.840.113549.1.1.1", cdx.CryptoPrimitiveSignature, "3072", cdx.CryptoPaddingPKCS1v15, 128, QuantumStatusVulnerable, true),
	"RSA_SIGN_RAW_PKCS1_4096":    rsaSpec("alg:rsa-raw-pkcs1-4096", "RSA-RAW-PKCS1-4096", "1.2.840.113549.1.1.1", cdx.CryptoPrimitiveSignature, "4096", cdx.CryptoPaddingPKCS1v15, 152, QuantumStatusVulnerable, true),

	// RSA Decrypt OAEP
	"RSA_DECRYPT_OAEP_2048_SHA256": rsaSpec("alg:rsa-oaep-2048-sha256", "RSA-OAEP-2048-SHA256", "1.2.840.113549.1.1.7", cdx.CryptoPrimitivePKE, "2048", cdx.CryptoPaddingOAEP, 112, QuantumStatusVulnerable, false),
	"RSA_DECRYPT_OAEP_3072_SHA256": rsaSpec("alg:rsa-oaep-3072-sha256", "RSA-OAEP-3072-SHA256", "1.2.840.113549.1.1.7", cdx.CryptoPrimitivePKE, "3072", cdx.CryptoPaddingOAEP, 128, QuantumStatusVulnerable, false),
	"RSA_DECRYPT_OAEP_4096_SHA256": rsaSpec("alg:rsa-oaep-4096-sha256", "RSA-OAEP-4096-SHA256", "1.2.840.113549.1.1.7", cdx.CryptoPrimitivePKE, "4096", cdx.CryptoPaddingOAEP, 152, QuantumStatusVulnerable, false),
	"RSA_DECRYPT_OAEP_4096_SHA512": rsaSpec("alg:rsa-oaep-4096-sha512", "RSA-OAEP-4096-SHA512", "1.2.840.113549.1.1.7", cdx.CryptoPrimitivePKE, "4096", cdx.CryptoPaddingOAEP, 152, QuantumStatusVulnerable, false),
	"RSA_DECRYPT_OAEP_2048_SHA1":   rsaSpec("alg:rsa-oaep-2048-sha1", "RSA-OAEP-2048-SHA1", "1.2.840.113549.1.1.7", cdx.CryptoPrimitivePKE, "2048", cdx.CryptoPaddingOAEP, 112, QuantumStatusWeak, false),
	"RSA_DECRYPT_OAEP_3072_SHA1":   rsaSpec("alg:rsa-oaep-3072-sha1", "RSA-OAEP-3072-SHA1", "1.2.840.113549.1.1.7", cdx.CryptoPrimitivePKE, "3072", cdx.CryptoPaddingOAEP, 128, QuantumStatusWeak, false),
	"RSA_DECRYPT_OAEP_4096_SHA1":   rsaSpec("alg:rsa-oaep-4096-sha1", "RSA-OAEP-4096-SHA1", "1.2.840.113549.1.1.7", cdx.CryptoPrimitivePKE, "4096", cdx.CryptoPaddingOAEP, 152, QuantumStatusWeak, false),

	// Elliptic Curve & EdDSA
	"EC_SIGN_P256_SHA256": {
		BomRef: "alg:ecdsa-p256-sha256", Name: "ECDSA-P256-SHA256", OID: "1.2.840.10045.4.3.2",
		Primitive: cdx.CryptoPrimitiveSignature, AlgorithmFamily: "ECDSA", ParameterSetIdentifier: "256", Curve: "NIST P-256",
		CryptoFunctions:        []cdx.CryptoFunction{cdx.CryptoFunctionSign, cdx.CryptoFunctionVerify},
		ClassicalSecurityLevel: 128, NistQuantumSecurityLevel: 0, QuantumStatus: QuantumStatusVulnerable, CNSA2Status: CNSA2StatusNonCompliant, IsAsymmetric: true,
	},
	"EC_SIGN_P384_SHA384": {
		BomRef: "alg:ecdsa-p384-sha384", Name: "ECDSA-P384-SHA384", OID: "1.2.840.10045.4.3.3",
		Primitive: cdx.CryptoPrimitiveSignature, AlgorithmFamily: "ECDSA", ParameterSetIdentifier: "384", Curve: "NIST P-384",
		CryptoFunctions:        []cdx.CryptoFunction{cdx.CryptoFunctionSign, cdx.CryptoFunctionVerify},
		ClassicalSecurityLevel: 192, NistQuantumSecurityLevel: 0, QuantumStatus: QuantumStatusVulnerable, CNSA2Status: CNSA2StatusNonCompliant, IsAsymmetric: true,
	},
	"EC_SIGN_SECP256K1_SHA256": {
		BomRef: "alg:ecdsa-secp256k1-sha256", Name: "ECDSA-secp256k1-SHA256", OID: "1.3.132.0.10",
		Primitive: cdx.CryptoPrimitiveSignature, AlgorithmFamily: "ECDSA", ParameterSetIdentifier: "256", Curve: "secp256k1",
		CryptoFunctions:        []cdx.CryptoFunction{cdx.CryptoFunctionSign, cdx.CryptoFunctionVerify},
		ClassicalSecurityLevel: 128, NistQuantumSecurityLevel: 0, QuantumStatus: QuantumStatusVulnerable, CNSA2Status: CNSA2StatusNonCompliant, IsAsymmetric: true,
	},
	"EC_SIGN_ED25519": {
		BomRef: "alg:ed25519", Name: "Ed25519", OID: "1.3.101.112",
		Primitive: cdx.CryptoPrimitiveSignature, AlgorithmFamily: "EdDSA", ParameterSetIdentifier: "25519", Curve: "Curve25519",
		CryptoFunctions:        []cdx.CryptoFunction{cdx.CryptoFunctionSign, cdx.CryptoFunctionVerify},
		ClassicalSecurityLevel: 128, NistQuantumSecurityLevel: 0, QuantumStatus: QuantumStatusVulnerable, CNSA2Status: CNSA2StatusNonCompliant, IsAsymmetric: true,
	},

	// HMAC
	"HMAC_SHA1": {
		BomRef: "alg:hmac-sha1", Name: "HMAC-SHA1", OID: "1.2.840.113549.2.7",
		Primitive: cdx.CryptoPrimitiveMAC, AlgorithmFamily: "HMAC", ParameterSetIdentifier: "160",
		CryptoFunctions:        []cdx.CryptoFunction{cdx.CryptoFunctionTag},
		ClassicalSecurityLevel: 80, NistQuantumSecurityLevel: 0, QuantumStatus: QuantumStatusWeak, CNSA2Status: CNSA2StatusNonCompliant,
	},
	"HMAC_SHA256": {
		BomRef: "alg:hmac-sha256", Name: "HMAC-SHA256", OID: "1.2.840.113549.2.9",
		Primitive: cdx.CryptoPrimitiveMAC, AlgorithmFamily: "HMAC", ParameterSetIdentifier: "256",
		CryptoFunctions:        []cdx.CryptoFunction{cdx.CryptoFunctionTag},
		ClassicalSecurityLevel: 256, NistQuantumSecurityLevel: 1, QuantumStatus: QuantumStatusSafe, CNSA2Status: CNSA2StatusNonCompliant,
	},
	"HMAC_SHA384": {
		BomRef: "alg:hmac-sha384", Name: "HMAC-SHA384", OID: "1.2.840.113549.2.10",
		Primitive: cdx.CryptoPrimitiveMAC, AlgorithmFamily: "HMAC", ParameterSetIdentifier: "384",
		CryptoFunctions:        []cdx.CryptoFunction{cdx.CryptoFunctionTag},
		ClassicalSecurityLevel: 384, NistQuantumSecurityLevel: 3, QuantumStatus: QuantumStatusSafe, CNSA2Status: CNSA2StatusCompliant,
	},
	"HMAC_SHA512": {
		BomRef: "alg:hmac-sha512", Name: "HMAC-SHA512", OID: "1.2.840.113549.2.11",
		Primitive: cdx.CryptoPrimitiveMAC, AlgorithmFamily: "HMAC", ParameterSetIdentifier: "512",
		CryptoFunctions:        []cdx.CryptoFunction{cdx.CryptoFunctionTag},
		ClassicalSecurityLevel: 512, NistQuantumSecurityLevel: 5, QuantumStatus: QuantumStatusSafe, CNSA2Status: CNSA2StatusCompliant,
	},

	// Post-Quantum Cryptography (NIST FIPS 203 / 204 / 205 + X-Wing)
	"PQ_SIGN_ML_DSA_44":             pqcSigSpec("alg:ml-dsa-44", "ML-DSA-44", "2.16.840.1.101.3.4.3.17", "ML-DSA", "44", 128, 2, CNSA2StatusNonCompliant),
	"PQ_SIGN_ML_DSA_44_EXTERNAL_MU": pqcSigSpec("alg:ml-dsa-44-external-mu", "ML-DSA-44-external-mu", "2.16.840.1.101.3.4.3.17", "ML-DSA", "44", 128, 2, CNSA2StatusNonCompliant),
	"PQ_SIGN_ML_DSA_65":             pqcSigSpec("alg:ml-dsa-65", "ML-DSA-65", "2.16.840.1.101.3.4.3.18", "ML-DSA", "65", 192, 3, CNSA2StatusNonCompliant),
	"PQ_SIGN_ML_DSA_65_EXTERNAL_MU": pqcSigSpec("alg:ml-dsa-65-external-mu", "ML-DSA-65-external-mu", "2.16.840.1.101.3.4.3.18", "ML-DSA", "65", 192, 3, CNSA2StatusNonCompliant),
	"PQ_SIGN_ML_DSA_87":             pqcSigSpec("alg:ml-dsa-87", "ML-DSA-87", "2.16.840.1.101.3.4.3.19", "ML-DSA", "87", 256, 5, CNSA2StatusCompliant),
	"PQ_SIGN_ML_DSA_87_EXTERNAL_MU": pqcSigSpec("alg:ml-dsa-87-external-mu", "ML-DSA-87-external-mu", "2.16.840.1.101.3.4.3.19", "ML-DSA", "87", 256, 5, CNSA2StatusCompliant),
	"PQ_SIGN_SLH_DSA_SHA2_128S":     pqcSigSpec("alg:slh-dsa-sha2-128s", "SLH-DSA-SHA2-128s", "2.16.840.1.101.3.4.3.20", "SLH-DSA", "128s", 128, 1, CNSA2StatusNonCompliant),
	"PQ_SIGN_SLH_DSA_SHA2_128F":     pqcSigSpec("alg:slh-dsa-sha2-128f", "SLH-DSA-SHA2-128f", "2.16.840.1.101.3.4.3.21", "SLH-DSA", "128f", 128, 1, CNSA2StatusNonCompliant),
	"PQ_SIGN_SLH_DSA_SHA2_192S":     pqcSigSpec("alg:slh-dsa-sha2-192s", "SLH-DSA-SHA2-192s", "2.16.840.1.101.3.4.3.22", "SLH-DSA", "192s", 192, 3, CNSA2StatusNonCompliant),
	"PQ_SIGN_SLH_DSA_SHA2_192F":     pqcSigSpec("alg:slh-dsa-sha2-192f", "SLH-DSA-SHA2-192f", "2.16.840.1.101.3.4.3.23", "SLH-DSA", "192f", 192, 3, CNSA2StatusNonCompliant),
	"PQ_SIGN_SLH_DSA_SHA2_256S":     pqcSigSpec("alg:slh-dsa-sha2-256s", "SLH-DSA-SHA2-256s", "2.16.840.1.101.3.4.3.24", "SLH-DSA", "256s", 256, 5, CNSA2StatusNonCompliant),
	"PQ_SIGN_SLH_DSA_SHA2_256F":     pqcSigSpec("alg:slh-dsa-sha2-256f", "SLH-DSA-SHA2-256f", "2.16.840.1.101.3.4.3.25", "SLH-DSA", "256f", 256, 5, CNSA2StatusNonCompliant),
	"PQ_SIGN_HASH_SLH_DSA_SHA2_128S_SHA256": pqcSigSpec(
		"alg:hash-slh-dsa-sha2-128s-sha256", "HashSLH-DSA-SHA2-128s-SHA256", "2.16.840.1.101.3.4.3.20", "SLH-DSA", "128s", 128, 1, CNSA2StatusNonCompliant,
	),
	"ML_KEM_512": {
		BomRef: "alg:ml-kem-512", Name: "ML-KEM-512", OID: "2.16.840.1.101.3.4.4.1",
		Primitive: cdx.CryptoPrimitiveKEM, AlgorithmFamily: "ML-KEM", ParameterSetIdentifier: "512",
		CryptoFunctions:        []cdx.CryptoFunction{cdx.CryptoFunctionEncapsulate, cdx.CryptoFunctionDecapsulate},
		ClassicalSecurityLevel: 128, NistQuantumSecurityLevel: 1, QuantumStatus: QuantumStatusSafe, CNSA2Status: CNSA2StatusNonCompliant, IsAsymmetric: true,
	},
	"ML_KEM_768": {
		BomRef: "alg:ml-kem-768", Name: "ML-KEM-768", OID: "2.16.840.1.101.3.4.4.2",
		Primitive: cdx.CryptoPrimitiveKEM, AlgorithmFamily: "ML-KEM", ParameterSetIdentifier: "768",
		CryptoFunctions:        []cdx.CryptoFunction{cdx.CryptoFunctionEncapsulate, cdx.CryptoFunctionDecapsulate},
		ClassicalSecurityLevel: 192, NistQuantumSecurityLevel: 3, QuantumStatus: QuantumStatusSafe, CNSA2Status: CNSA2StatusNonCompliant, IsAsymmetric: true,
	},
	"ML_KEM_1024": {
		BomRef: "alg:ml-kem-1024", Name: "ML-KEM-1024", OID: "2.16.840.1.101.3.4.4.3",
		Primitive: cdx.CryptoPrimitiveKEM, AlgorithmFamily: "ML-KEM", ParameterSetIdentifier: "1024",
		CryptoFunctions:        []cdx.CryptoFunction{cdx.CryptoFunctionEncapsulate, cdx.CryptoFunctionDecapsulate},
		ClassicalSecurityLevel: 256, NistQuantumSecurityLevel: 5, QuantumStatus: QuantumStatusSafe, CNSA2Status: CNSA2StatusCompliant, IsAsymmetric: true,
	},
	"KEM_XWING": {
		BomRef: "alg:x-wing", Name: "X-Wing (ML-KEM-768 + X25519)",
		Primitive: cdx.CryptoPrimitiveKEM, AlgorithmFamily: "ML-KEM-Hybrid", ParameterSetIdentifier: "768",
		CryptoFunctions:        []cdx.CryptoFunction{cdx.CryptoFunctionEncapsulate, cdx.CryptoFunctionDecapsulate},
		ClassicalSecurityLevel: 192, NistQuantumSecurityLevel: 3, QuantumStatus: QuantumStatusSafe, CNSA2Status: CNSA2StatusNonCompliant, IsAsymmetric: true,
	},
}

func rsaSpec(bomRef, name, oid string, primitive cdx.CryptoPrimitive, bits string, padding cdx.CryptoPadding, classical int, qStatus string, isSign bool) AlgorithmSpec {
	fns := []cdx.CryptoFunction{cdx.CryptoFunctionEncrypt, cdx.CryptoFunctionDecrypt}
	if isSign {
		fns = []cdx.CryptoFunction{cdx.CryptoFunctionSign, cdx.CryptoFunctionVerify}
	}
	return AlgorithmSpec{
		BomRef: bomRef, Name: name, OID: oid,
		Primitive: primitive, AlgorithmFamily: "RSA", ParameterSetIdentifier: bits,
		Padding: padding, CryptoFunctions: fns,
		ClassicalSecurityLevel: classical, NistQuantumSecurityLevel: 0, QuantumStatus: qStatus, CNSA2Status: CNSA2StatusNonCompliant, IsAsymmetric: true,
	}
}

func pqcSigSpec(bomRef, name, oid, family, param string, classical, nistLevel int, cnsa2 string) AlgorithmSpec {
	return AlgorithmSpec{
		BomRef: bomRef, Name: name, OID: oid,
		Primitive: cdx.CryptoPrimitiveSignature, AlgorithmFamily: family, ParameterSetIdentifier: param,
		CryptoFunctions:        []cdx.CryptoFunction{cdx.CryptoFunctionSign, cdx.CryptoFunctionVerify},
		ClassicalSecurityLevel: classical, NistQuantumSecurityLevel: nistLevel, QuantumStatus: QuantumStatusSafe, CNSA2Status: cnsa2, IsAsymmetric: true,
	}
}

// HybridTLSPQCKEXSpec returns the CycloneDX algorithm spec for X25519MLKEM768,
// the hybrid TLS 1.3 post-quantum key exchange used by Cloud Load Balancing.
func HybridTLSPQCKEXSpec() AlgorithmSpec {
	return AlgorithmSpec{
		BomRef:                 "alg:x25519-mlkem768",
		Name:                   "X25519MLKEM768 (Hybrid TLS 1.3 KEM)",
		Primitive:              cdx.CryptoPrimitiveKEM,
		AlgorithmFamily:        "ML-KEM-Hybrid",
		ParameterSetIdentifier: "768",
		Curve:                  "X25519",
		CryptoFunctions:        []cdx.CryptoFunction{cdx.CryptoFunctionEncapsulate, cdx.CryptoFunctionDecapsulate},
		ClassicalSecurityLevel: 192, NistQuantumSecurityLevel: 3, QuantumStatus: QuantumStatusSafe, CNSA2Status: CNSA2StatusNonCompliant, IsAsymmetric: true,
	}
}

// LookupKMSAlgorithm maps a Cloud KMS CryptoKeyVersionAlgorithm string to normalized CycloneDX metadata.
func LookupKMSAlgorithm(alg string) AlgorithmSpec {
	key := strings.ToUpper(strings.TrimSpace(alg))
	if spec, ok := kmsAlgorithmTable[key]; ok {
		return spec
	}
	if key == "" {
		key = "UNKNOWN"
	}
	slug := strings.ToLower(strings.ReplaceAll(key, "_", "-"))
	return AlgorithmSpec{
		BomRef:        "alg:gcp-kms-" + slug,
		Name:          key,
		Primitive:     cdx.CryptoPrimitiveUnknown,
		QuantumStatus: QuantumStatusUnknown,
		CNSA2Status:   CNSA2StatusUnknown,
	}
}

// LookupX509SignatureAlgorithm maps a parsed Go x509.SignatureAlgorithm to an AlgorithmSpec.
func LookupX509SignatureAlgorithm(sigAlg x509.SignatureAlgorithm) AlgorithmSpec {
	switch sigAlg {
	case x509.SHA256WithRSA:
		return rsaSpec("alg:sha256-with-rsa", "SHA256withRSA", "1.2.840.113549.1.1.11", cdx.CryptoPrimitiveSignature, "", cdx.CryptoPaddingPKCS1v15, 112, QuantumStatusVulnerable, true)
	case x509.SHA384WithRSA:
		return rsaSpec("alg:sha384-with-rsa", "SHA384withRSA", "1.2.840.113549.1.1.12", cdx.CryptoPrimitiveSignature, "", cdx.CryptoPaddingPKCS1v15, 128, QuantumStatusVulnerable, true)
	case x509.SHA512WithRSA:
		return rsaSpec("alg:sha512-with-rsa", "SHA512withRSA", "1.2.840.113549.1.1.13", cdx.CryptoPrimitiveSignature, "", cdx.CryptoPaddingPKCS1v15, 128, QuantumStatusVulnerable, true)
	case x509.SHA256WithRSAPSS:
		return rsaSpec("alg:sha256-with-rsapss", "SHA256withRSA-PSS", "1.2.840.113549.1.1.10", cdx.CryptoPrimitiveSignature, "", cdx.CryptoPaddingOther, 112, QuantumStatusVulnerable, true)
	case x509.SHA384WithRSAPSS:
		return rsaSpec("alg:sha384-with-rsapss", "SHA384withRSA-PSS", "1.2.840.113549.1.1.10", cdx.CryptoPrimitiveSignature, "", cdx.CryptoPaddingOther, 128, QuantumStatusVulnerable, true)
	case x509.SHA512WithRSAPSS:
		return rsaSpec("alg:sha512-with-rsapss", "SHA512withRSA-PSS", "1.2.840.113549.1.1.10", cdx.CryptoPrimitiveSignature, "", cdx.CryptoPaddingOther, 128, QuantumStatusVulnerable, true)
	case x509.ECDSAWithSHA256:
		return kmsAlgorithmTable["EC_SIGN_P256_SHA256"]
	case x509.ECDSAWithSHA384:
		return kmsAlgorithmTable["EC_SIGN_P384_SHA384"]
	case x509.ECDSAWithSHA512:
		return AlgorithmSpec{
			BomRef: "alg:ecdsa-p521-sha512", Name: "ECDSA-SHA512", OID: "1.2.840.10045.4.3.4",
			Primitive: cdx.CryptoPrimitiveSignature, AlgorithmFamily: "ECDSA", ParameterSetIdentifier: "512",
			CryptoFunctions:        []cdx.CryptoFunction{cdx.CryptoFunctionSign, cdx.CryptoFunctionVerify},
			ClassicalSecurityLevel: 256, NistQuantumSecurityLevel: 0, QuantumStatus: QuantumStatusVulnerable, CNSA2Status: CNSA2StatusNonCompliant, IsAsymmetric: true,
		}
	case x509.PureEd25519:
		return kmsAlgorithmTable["EC_SIGN_ED25519"]
	case x509.SHA1WithRSA:
		return rsaSpec("alg:sha1-with-rsa", "SHA1withRSA", "1.2.840.113549.1.1.5", cdx.CryptoPrimitiveSignature, "", cdx.CryptoPaddingPKCS1v15, 80, QuantumStatusWeak, true)
	case x509.ECDSAWithSHA1:
		return AlgorithmSpec{
			BomRef: "alg:ecdsa-sha1", Name: "ECDSA-SHA1", OID: "1.2.840.10045.4.1",
			Primitive: cdx.CryptoPrimitiveSignature, AlgorithmFamily: "ECDSA",
			CryptoFunctions:        []cdx.CryptoFunction{cdx.CryptoFunctionSign, cdx.CryptoFunctionVerify},
			ClassicalSecurityLevel: 80, NistQuantumSecurityLevel: 0, QuantumStatus: QuantumStatusWeak, CNSA2Status: CNSA2StatusNonCompliant, IsAsymmetric: true,
		}
	case x509.MD5WithRSA:
		return rsaSpec("alg:md5-with-rsa", "MD5withRSA", "1.2.840.113549.1.1.4", cdx.CryptoPrimitiveSignature, "", cdx.CryptoPaddingPKCS1v15, 64, QuantumStatusWeak, true)
	default:
		name := sigAlg.String()
		slug := strings.ToLower(strings.ReplaceAll(name, " ", "-"))
		return AlgorithmSpec{
			BomRef:        "alg:x509-sig-" + slug,
			Name:          name,
			Primitive:     cdx.CryptoPrimitiveSignature,
			QuantumStatus: QuantumStatusUnknown,
			CNSA2Status:   CNSA2StatusUnknown,
			IsAsymmetric:  true,
		}
	}
}

// LookupX509PublicKeyAlgorithm inspects a parsed X.509 public key and returns its algorithm spec and bit size.
func LookupX509PublicKeyAlgorithm(pub any) (AlgorithmSpec, int, string) {
	switch k := pub.(type) {
	case *rsa.PublicKey:
		bits := k.N.BitLen()
		qStatus := QuantumStatusVulnerable
		classical := 112
		switch {
		case bits < 2048:
			qStatus = QuantumStatusWeak
			classical = 80
		case bits >= 4096:
			classical = 152
		case bits >= 3072:
			classical = 128
		}
		spec := rsaSpec(
			fmt.Sprintf("alg:rsa-%d", bits),
			fmt.Sprintf("RSA-%d", bits),
			"1.2.840.113549.1.1.1",
			cdx.CryptoPrimitivePKE,
			fmt.Sprintf("%d", bits),
			cdx.CryptoPaddingUnknown,
			classical,
			qStatus,
			false,
		)
		return spec, bits, fmt.Sprintf("RSA-%d", bits)

	case *ecdsa.PublicKey:
		bits := k.Curve.Params().BitSize
		curveName := k.Curve.Params().Name
		oid := ""
		switch k.Curve {
		case elliptic.P256():
			oid = "1.2.840.10045.3.1.7"
		case elliptic.P384():
			oid = "1.3.132.0.34"
		case elliptic.P521():
			oid = "1.3.132.0.35"
		}
		qStatus := QuantumStatusVulnerable
		if bits < 224 {
			qStatus = QuantumStatusWeak
		}
		spec := AlgorithmSpec{
			BomRef:                 fmt.Sprintf("alg:ec-%s", strings.ToLower(curveName)),
			Name:                   fmt.Sprintf("EC-%s", curveName),
			OID:                    oid,
			Primitive:              cdx.CryptoPrimitiveSignature,
			AlgorithmFamily:        "ECDSA",
			ParameterSetIdentifier: fmt.Sprintf("%d", bits),
			Curve:                  curveName,
			CryptoFunctions:        []cdx.CryptoFunction{cdx.CryptoFunctionSign, cdx.CryptoFunctionVerify},
			ClassicalSecurityLevel: bits / 2,
			QuantumStatus:          qStatus,
			CNSA2Status:            CNSA2StatusNonCompliant,
			IsAsymmetric:           true,
		}
		return spec, bits, fmt.Sprintf("EC-%s", curveName)

	case ed25519.PublicKey:
		return kmsAlgorithmTable["EC_SIGN_ED25519"], 256, "Ed25519"

	default:
		return AlgorithmSpec{
			BomRef:        "alg:unknown-pubkey",
			Name:          "UnknownPublicKey",
			Primitive:     cdx.CryptoPrimitiveUnknown,
			QuantumStatus: QuantumStatusUnknown,
			CNSA2Status:   CNSA2StatusUnknown,
		}, 0, "Unknown"
	}
}

// WorstQuantumStatus returns the higher-severity quantum status between a and b.
func WorstQuantumStatus(a, b string) string {
	rank := map[string]int{
		QuantumStatusSafe:       1,
		QuantumStatusUnknown:    2,
		QuantumStatusVulnerable: 3,
		QuantumStatusWeak:       4,
	}
	if rank[b] > rank[a] {
		return b
	}
	if a == "" {
		return b
	}
	return a
}

// WorstCNSA2Status returns the stricter CNSA 2.0 status between a and b.
func WorstCNSA2Status(a, b string) string {
	rank := map[string]int{
		CNSA2StatusCompliant:    1,
		CNSA2StatusUnknown:      2,
		CNSA2StatusNonCompliant: 3,
	}
	if rank[b] > rank[a] {
		return b
	}
	if a == "" {
		return b
	}
	return a
}
