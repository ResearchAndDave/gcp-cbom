package catalog

import (
	"strconv"
	"strings"

	cdx "github.com/CycloneDX/cyclonedx-go"
)

type statusPair struct {
	quantum string
	cnsa2   string
}

var oidStatusIndex = buildOIDStatusIndex()

func buildOIDStatusIndex() map[string]statusPair {
	idx := map[string]statusPair{
		// Standard digest OIDs commonly emitted by external CBOM tools
		"1.2.840.113549.2.5":     {QuantumStatusWeak, CNSA2StatusNonCompliant}, // MD5
		"1.3.14.3.2.26":          {QuantumStatusWeak, CNSA2StatusNonCompliant}, // SHA-1
		"2.16.840.1.101.3.4.2.1": {QuantumStatusSafe, CNSA2StatusNonCompliant}, // SHA-256
		"2.16.840.1.101.3.4.2.2": {QuantumStatusSafe, CNSA2StatusCompliant},    // SHA-384
		"2.16.840.1.101.3.4.2.3": {QuantumStatusSafe, CNSA2StatusCompliant},    // SHA-512
		"2.16.840.1.101.3.4.2.4": {QuantumStatusSafe, CNSA2StatusNonCompliant}, // SHA-224
	}
	for k, spec := range kmsAlgorithmTable {
		if spec.OID == "" {
			continue
		}
		// Shared RSA-OAEP OID 1.2.840.113549.1.1.7 covers both SHA1 (weak) and SHA256 (vulnerable);
		// let name heuristics flag SHA-1 explicitly and keep OID baseline non-weak.
		if strings.HasSuffix(k, "_SHA1") {
			continue
		}
		if _, exists := idx[spec.OID]; !exists {
			idx[spec.OID] = statusPair{spec.QuantumStatus, spec.CNSA2Status}
		}
	}
	return idx
}

// ClassifyCryptoComponent derives NIST PQC and NSA CNSA 2.0 readiness statuses
// for an arbitrary CycloneDX 1.6 cryptographic component (e.g., from cbomkit-theia or cdxgen).
func ClassifyCryptoComponent(c cdx.Component) (quantumStatus, cnsa2Status string) {
	if c.CryptoProperties == nil {
		return QuantumStatusUnknown, CNSA2StatusUnknown
	}
	switch c.CryptoProperties.AssetType {
	case cdx.CryptoAssetTypeAlgorithm:
		quantumStatus, cnsa2Status = classifyAlgorithmComponent(c)
	case cdx.CryptoAssetTypeProtocol:
		quantumStatus, cnsa2Status = classifyProtocolComponent(c)
	default:
		return QuantumStatusUnknown, CNSA2StatusUnknown
	}
	if cnsa2Status == CNSA2StatusCompliant && quantumStatus != QuantumStatusSafe {
		cnsa2Status = CNSA2StatusNonCompliant
	}
	return quantumStatus, cnsa2Status
}

func classifyAlgorithmComponent(c cdx.Component) (string, string) {
	cp := c.CryptoProperties
	ap := cp.AlgorithmProperties

	var parts []string
	parts = append(parts, c.Name)
	var mode cdx.CryptoAlgorithmMode
	var param, family string
	var classicalLevel int
	var nistLevel int
	hasNist := false
	var prim cdx.CryptoPrimitive

	if ap != nil {
		parts = append(parts, ap.AlgorithmFamily, ap.ParameterSetIdentifier, ap.Curve, ap.EllipticCurve, string(ap.Mode))
		mode = ap.Mode
		param = ap.ParameterSetIdentifier
		family = ap.AlgorithmFamily
		prim = ap.Primitive
		if ap.ClassicalSecurityLevel != nil {
			classicalLevel = *ap.ClassicalSecurityLevel
		}
		if ap.NistQuantumSecurityLevel != nil {
			nistLevel = *ap.NistQuantumSecurityLevel
			hasNist = true
		}
	}
	if family == "" && c.Properties != nil {
		for _, p := range *c.Properties {
			if p.Name == "gcp:cbom:algorithm-family" && p.Value != "" {
				family = p.Value
				parts = append(parts, family)
				break
			}
		}
	}

	upper := strings.ToUpper(strings.Join(parts, " "))

	// 1. Weak / broken primitives and modes take highest precedence.
	if hasAnyToken(upper, "MD4", "MD5", "SHA1", "SHA-1", "DES", "3DES", "TDES", "RC2", "RC4", "BLOWFISH") {
		return QuantumStatusWeak, CNSA2StatusNonCompliant
	}
	if mode == cdx.CryptoAlgorithmModeECB || strings.Contains(upper, "-ECB") || strings.Contains(upper, "_ECB") {
		return QuantumStatusWeak, CNSA2StatusNonCompliant
	}
	if isClassicalDSA(upper, family) {
		return QuantumStatusWeak, CNSA2StatusNonCompliant
	}
	if hasAnyToken(upper, "P-192", "P192", "SECP192", "SECP192R1", "PRIME192", "PRIME192V1", "P-160", "SECP160") {
		return QuantumStatusWeak, CNSA2StatusNonCompliant
	}
	if strings.Contains(upper, "ECDSA") || strings.Contains(upper, "ECDH") || strings.Contains(strings.ToUpper(family), "EC") {
		if bits := extractKeyBits(upper, param); bits > 0 && bits < 224 {
			return QuantumStatusWeak, CNSA2StatusNonCompliant
		}
	}
	if strings.Contains(upper, "RSA") {
		if bits := extractKeyBits(upper, param); bits > 0 && bits < 2048 {
			return QuantumStatusWeak, CNSA2StatusNonCompliant
		}
	}
	if classicalLevel > 0 && classicalLevel < 112 {
		return QuantumStatusWeak, CNSA2StatusNonCompliant
	}

	// 2. Match exact OID against catalog table.
	if cp.OID != "" {
		if sp, ok := oidStatusIndex[strings.TrimSpace(cp.OID)]; ok {
			return sp.quantum, sp.cnsa2
		}
	}

	// 3. Post-Quantum Cryptography (CNSA 2.0 vs. general NIST PQC / hybrid).
	if hasAnyToken(upper, "ML-KEM-1024", "ML_KEM_1024", "ML-DSA-87", "ML_DSA_87", "LMS", "HSS", "XMSS") {
		return QuantumStatusSafe, CNSA2StatusCompliant
	}
	if hasAnyToken(upper,
		"ML-KEM", "ML_KEM", "ML-DSA", "ML_DSA", "SLH-DSA", "SLH_DSA",
		"SPHINCS", "X-WING", "XWING", "KYBER", "DILITHIUM", "FALCON",
	) {
		return QuantumStatusSafe, CNSA2StatusNonCompliant
	}

	// 4. Classical asymmetric key exchange / signatures / PKE (broken by Shor's).
	if hasAnyToken(upper,
		"RSA", "ECDSA", "ECDH", "ECDHE", "X25519", "X448", "ED25519", "ED448", "EDDSA",
		"DIFFIE-HELLMAN", "DIFFIE_HELLMAN", "P-256", "P256", "P-384", "P384", "P-521", "P521",
		"SECP", "PRIME256",
	) || prim == cdx.CryptoPrimitivePKE || prim == cdx.CryptoPrimitiveKeyAgree {
		return QuantumStatusVulnerable, CNSA2StatusNonCompliant
	}

	// 5. Symmetric ciphers, hashes, MACs, and KDFs.
	if hasAnyToken(upper, "AES-256", "AES256", "AES_256", "SHA-384", "SHA384", "SHA_384", "SHA-512", "SHA512", "SHA_512", "SHA3-384", "SHA3-512") {
		return QuantumStatusSafe, CNSA2StatusCompliant
	}
	if strings.Contains(upper, "AES") && strings.TrimSpace(param) == "256" {
		return QuantumStatusSafe, CNSA2StatusCompliant
	}
	if hasAnyToken(upper,
		"AES", "CHACHA20", "SHA-256", "SHA256", "SHA_256", "SHA3-256",
		"SHA-224", "SHA224", "BLAKE2", "PBKDF2", "HKDF", "ARGON2", "SCRYPT",
	) {
		return QuantumStatusSafe, CNSA2StatusNonCompliant
	}

	if hasNist && nistLevel > 0 {
		return QuantumStatusSafe, CNSA2StatusUnknown
	}
	return QuantumStatusUnknown, CNSA2StatusUnknown
}

func classifyProtocolComponent(c cdx.Component) (string, string) {
	pp := c.CryptoProperties.ProtocolProperties
	if pp == nil {
		return QuantumStatusUnknown, CNSA2StatusUnknown
	}
	ver := strings.TrimSpace(pp.Version)
	upperVer := strings.ToUpper(ver)
	upperName := strings.ToUpper(c.Name)

	switch pp.Type {
	case cdx.CryptoProtocolTypeTLS:
		if strings.Contains(upperVer, "SSL") || strings.Contains(upperName, "SSLV") || strings.Contains(upperName, "SSL 2") || strings.Contains(upperName, "SSL 3") {
			return QuantumStatusWeak, CNSA2StatusNonCompliant
		}
		var suites []CipherSuiteSpec
		if pp.CipherSuites != nil {
			for _, cs := range *pp.CipherSuites {
				suites = append(suites, lookupCipherSuite(cs.Name))
			}
		}
		if ver != "" || len(suites) > 0 {
			if IsLegacyTLS(ver, suites) {
				return QuantumStatusWeak, CNSA2StatusNonCompliant
			}
			// Check if any cipher suite explicitly advertises hybrid PQC KEM.
			for _, cs := range suites {
				if strings.Contains(cs.Name, "MLKEM") || strings.Contains(cs.Name, "KYBER") {
					return QuantumStatusSafe, CNSA2StatusNonCompliant
				}
			}
			return QuantumStatusVulnerable, CNSA2StatusNonCompliant
		}
		return QuantumStatusVulnerable, CNSA2StatusNonCompliant

	case cdx.CryptoProtocolTypeIKE:
		if ver == "1" || strings.HasPrefix(ver, "1.") || strings.Contains(upperName, "IKEV1") {
			return QuantumStatusWeak, CNSA2StatusNonCompliant
		}
		return QuantumStatusVulnerable, CNSA2StatusNonCompliant

	case cdx.CryptoProtocolTypeSSH:
		return QuantumStatusVulnerable, CNSA2StatusNonCompliant

	default:
		return QuantumStatusUnknown, CNSA2StatusUnknown
	}
}

func hasAnyToken(upper string, tokens ...string) bool {
	for _, tok := range tokens {
		if strings.Contains(upper, tok) {
			return true
		}
	}
	return false
}

func isClassicalDSA(upper, family string) bool {
	if strings.EqualFold(strings.TrimSpace(family), "DSA") {
		return true
	}
	for _, sep := range []string{"-", "_", " ", "/"} {
		for _, word := range strings.Split(upper, sep) {
			if word == "DSA" {
				// Avoid misclassifying ECDSA / EdDSA / ML-DSA / SLH-DSA when split on '-'
				if strings.Contains(upper, "ML-DSA") || strings.Contains(upper, "ML_DSA") ||
					strings.Contains(upper, "SLH-DSA") || strings.Contains(upper, "SLH_DSA") ||
					strings.Contains(upper, "ECDSA") || strings.Contains(upper, "EDDSA") {
					continue
				}
				return true
			}
		}
	}
	return upper == "DSA"
}

func extractKeyBits(upper, param string) int {
	if n, err := strconv.Atoi(strings.TrimSpace(param)); err == nil && n > 0 {
		return n
	}
	clean := upper
	for _, hashTok := range []string{
		"SHA-512", "SHA512", "SHA_512",
		"SHA-384", "SHA384", "SHA_384",
		"SHA-256", "SHA256", "SHA_256",
		"SHA-224", "SHA224", "SHA_224",
	} {
		clean = strings.ReplaceAll(clean, hashTok, "")
	}
	for _, candidate := range []int{4096, 3072, 2048, 1536, 1024, 768, 512, 384, 256, 224, 192, 160, 128} {
		s := strconv.Itoa(candidate)
		if strings.Contains(clean, s) {
			return candidate
		}
	}
	return 0
}
