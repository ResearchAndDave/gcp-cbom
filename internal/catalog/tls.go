package catalog

import "strings"

// CipherSuiteSpec represents a TLS cipher suite with its IANA hex code and legacy CBC flag.
type CipherSuiteSpec struct {
	Name      string
	IANAHex   string
	LegacyCBC bool
}

var knownCipherSuites = map[string]CipherSuiteSpec{
	// TLS 1.3 suites (always active when TLS 1.3 is negotiated)
	"TLS_AES_128_GCM_SHA256":       {Name: "TLS_AES_128_GCM_SHA256", IANAHex: "0x1301"},
	"TLS_AES_256_GCM_SHA384":       {Name: "TLS_AES_256_GCM_SHA384", IANAHex: "0x1302"},
	"TLS_CHACHA20_POLY1305_SHA256": {Name: "TLS_CHACHA20_POLY1305_SHA256", IANAHex: "0x1303"},

	// Modern / Restricted TLS 1.2 AEAD suites
	"TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256": {Name: "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256", IANAHex: "0xCCA9"},
	"TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256":   {Name: "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256", IANAHex: "0xCCA8"},
	"TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256":       {Name: "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256", IANAHex: "0xC02B"},
	"TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256":         {Name: "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256", IANAHex: "0xC02F"},
	"TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384":       {Name: "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384", IANAHex: "0xC02C"},
	"TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384":         {Name: "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384", IANAHex: "0xC030"},

	// Legacy CBC suites (included in COMPATIBLE and selectable in CUSTOM)
	"TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA":    {Name: "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA", IANAHex: "0xC009", LegacyCBC: true},
	"TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA":      {Name: "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA", IANAHex: "0xC013", LegacyCBC: true},
	"TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA":    {Name: "TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA", IANAHex: "0xC00A", LegacyCBC: true},
	"TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA":      {Name: "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA", IANAHex: "0xC014", LegacyCBC: true},
	"TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256": {Name: "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256", IANAHex: "0xC023", LegacyCBC: true},
	"TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256":   {Name: "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256", IANAHex: "0xC027", LegacyCBC: true},
	"TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA384": {Name: "TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA384", IANAHex: "0xC024", LegacyCBC: true},
	"TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA384":   {Name: "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA384", IANAHex: "0xC028", LegacyCBC: true},
	"TLS_RSA_WITH_AES_128_GCM_SHA256":         {Name: "TLS_RSA_WITH_AES_128_GCM_SHA256", IANAHex: "0x009C", LegacyCBC: true},
	"TLS_RSA_WITH_AES_256_GCM_SHA384":         {Name: "TLS_RSA_WITH_AES_256_GCM_SHA384", IANAHex: "0x009D", LegacyCBC: true},
	"TLS_RSA_WITH_AES_128_CBC_SHA":            {Name: "TLS_RSA_WITH_AES_128_CBC_SHA", IANAHex: "0x002F", LegacyCBC: true},
	"TLS_RSA_WITH_AES_256_CBC_SHA":            {Name: "TLS_RSA_WITH_AES_256_CBC_SHA", IANAHex: "0x0035", LegacyCBC: true},
	"TLS_RSA_WITH_3DES_EDE_CBC_SHA":           {Name: "TLS_RSA_WITH_3DES_EDE_CBC_SHA", IANAHex: "0x000A", LegacyCBC: true},
}

var tls13Suites = []string{
	"TLS_AES_128_GCM_SHA256",
	"TLS_AES_256_GCM_SHA384",
	"TLS_CHACHA20_POLY1305_SHA256",
}

var modernSuites = []string{
	"TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256",
	"TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256",
	"TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256",
	"TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
	"TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384",
	"TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384",
}

var fips202205Suites = []string{
	"TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256",
	"TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
	"TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384",
	"TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384",
}

var legacyCBCSuites = []string{
	"TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA",
	"TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA",
	"TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA",
	"TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA",
	"TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256",
	"TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256",
	"TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA384",
	"TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA384",
}

// NormalizeTLSVersion converts GCP SslPolicy minTlsVersion values into CycloneDX version strings.
func NormalizeTLSVersion(v string) string {
	switch strings.ToUpper(strings.TrimSpace(v)) {
	case "TLS_1_0", "1.0":
		return "1.0"
	case "TLS_1_1", "1.1":
		return "1.1"
	case "TLS_1_2", "1.2":
		return "1.2"
	case "TLS_1_3", "1.3":
		return "1.3"
	case "":
		return "1.0"
	default:
		return v
	}
}

// ExpandSSLPolicyCiphers expands a GCP SslPolicy configuration into explicit CipherSuiteSpecs.
func ExpandSSLPolicyCiphers(profile, minTLSVersion string, enabledFeatures, customFeatures []string) []CipherSuiteSpec {
	normVer := NormalizeTLSVersion(minTLSVersion)
	prof := strings.ToUpper(strings.TrimSpace(profile))
	if prof == "" {
		prof = "COMPATIBLE"
	}

	var names []string
	switch {
	case len(enabledFeatures) > 0:
		names = append(names, enabledFeatures...)
	case prof == "CUSTOM":
		names = append(names, customFeatures...)
	case prof == "FIPS_202205":
		names = append(names, fips202205Suites...)
	case prof == "MODERN" || prof == "RESTRICTED":
		if normVer != "1.3" {
			names = append(names, modernSuites...)
		}
	default: // COMPATIBLE
		names = append(names, modernSuites...)
		names = append(names, legacyCBCSuites...)
	}

	// GCP automatically handles TLS 1.3 suites alongside TLS <= 1.2 policy profiles.
	if prof == "FIPS_202205" {
		names = append(names, "TLS_AES_128_GCM_SHA256", "TLS_AES_256_GCM_SHA384")
	} else {
		names = append(names, tls13Suites...)
	}

	seen := make(map[string]struct{}, len(names))
	out := make([]CipherSuiteSpec, 0, len(names))
	for _, n := range names {
		n = strings.TrimSpace(n)
		if n == "" {
			continue
		}
		if _, exists := seen[n]; exists {
			continue
		}
		seen[n] = struct{}{}
		out = append(out, lookupCipherSuite(n))
	}
	return out
}

func lookupCipherSuite(name string) CipherSuiteSpec {
	upper := strings.ToUpper(strings.TrimSpace(name))
	if spec, ok := knownCipherSuites[upper]; ok {
		return spec
	}
	return CipherSuiteSpec{
		Name:      upper,
		LegacyCBC: strings.Contains(upper, "_CBC_") || strings.Contains(upper, "_3DES_") || strings.HasPrefix(upper, "TLS_RSA_"),
	}
}

// IsLegacyTLS returns true if the policy permits TLS < 1.2 or includes legacy CBC/non-PFS suites.
func IsLegacyTLS(minVersion string, suites []CipherSuiteSpec) bool {
	ver := NormalizeTLSVersion(minVersion)
	if ver == "1.0" || ver == "1.1" {
		return true
	}
	for _, s := range suites {
		if s.LegacyCBC {
			return true
		}
	}
	return false
}

// NormalizePostQuantumKeyExchange normalizes Compute SslPolicy postQuantumKeyExchange values.
func NormalizePostQuantumKeyExchange(v string) string {
	switch strings.ToUpper(strings.TrimSpace(v)) {
	case "", "DEFAULT":
		return "DEFAULT"
	case "ENABLED":
		return "ENABLED"
	case "DEFERRED":
		return "DEFERRED"
	default:
		return strings.ToUpper(strings.TrimSpace(v))
	}
}
