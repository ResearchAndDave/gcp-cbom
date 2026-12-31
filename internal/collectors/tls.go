package collectors

import (
	"fmt"
	"strings"

	cdx "github.com/CycloneDX/cyclonedx-go"
	"github.com/ResearchAndDave/gcp-cbom/internal/catalog"
	"github.com/ResearchAndDave/gcp-cbom/internal/cbom"
	"github.com/ResearchAndDave/gcp-cbom/internal/source"
)

const (
	assetTypeSSLPolicy        = "compute.googleapis.com/SslPolicy"
	assetTypeTargetHTTPSProxy = "compute.googleapis.com/TargetHttpsProxy"
	assetTypeTargetSSLProxy   = "compute.googleapis.com/TargetSslProxy"
	assetTypeServerTLSPolicy  = "networksecurity.googleapis.com/ServerTlsPolicy"
	assetTypeClientTLSPolicy  = "networksecurity.googleapis.com/ClientTlsPolicy"

	ImplicitDefaultTLSBomRef = "gcp:tls:implicit-default-compatible-tls-1.0"
)

// TLSCollector inventories Compute Engine SslPolicies, TargetHttpsProxy/TargetSslProxy
// resources (including GCP's implicit COMPATIBLE / TLS 1.0 default), and Network Security
// ServerTlsPolicy / ClientTlsPolicy mTLS configurations.
type TLSCollector struct{}

func NewTLSCollector() *TLSCollector { return &TLSCollector{} }

func (c *TLSCollector) Name() string { return "tls" }

func (c *TLSCollector) AssetTypes() []string {
	return []string{
		assetTypeSSLPolicy,
		assetTypeTargetHTTPSProxy,
		assetTypeTargetSSLProxy,
		assetTypeServerTLSPolicy,
		assetTypeClientTLSPolicy,
	}
}

func (c *TLSCollector) Collect(assets []source.RawAsset, b *cbom.Builder) error {
	for _, a := range assets {
		if a.AssetType != assetTypeSSLPolicy {
			continue
		}
		ref := source.NormalizeComputeRef(a.Name)
		profile := source.GetString(a.Data, "profile")
		if profile == "" {
			profile = "COMPATIBLE"
		}
		minVerRaw := source.GetString(a.Data, "minTlsVersion")
		enabled := source.GetStringSlice(a.Data, "enabledFeatures")
		custom := source.GetStringSlice(a.Data, "customFeatures")
		pqKex := catalog.NormalizePostQuantumKeyExchange(source.GetString(a.Data, "postQuantumKeyExchange"))

		c.emitSSLPolicy(b, ref, source.ShortResourceName(ref), a.Location, profile, minVerRaw, pqKex, enabled, custom, false, HierarchyProps(a))
	}

	for _, a := range assets {
		if a.AssetType != assetTypeTargetHTTPSProxy && a.AssetType != assetTypeTargetSSLProxy {
			continue
		}
		proxyRef := source.NormalizeComputeRef(a.Name)
		sslPolicyRaw := source.GetString(a.Data, "sslPolicy")
		sslCerts := source.GetStringSlice(a.Data, "sslCertificates")
		certMap := source.GetString(a.Data, "certificateMap")

		props := []cdx.Property{
			{Name: cbom.PropAssetType, Value: a.AssetType},
		}
		if a.Location != "" {
			props = append(props, cdx.Property{Name: "gcp:location", Value: a.Location})
		}
		props = append(props, HierarchyProps(a)...)

		var policyRef string
		if sslPolicyRaw != "" {
			policyRef = source.NormalizeComputeRef(sslPolicyRaw)
			b.EnsureStubComponent(policyRef, source.ShortResourceName(policyRef), cdx.ComponentTypeCryptographicAsset, []cdx.Property{
				{Name: cbom.PropAssetType, Value: assetTypeSSLPolicy},
			})
			props = append(props, cdx.Property{Name: "gcp:tls:uses-implicit-default", Value: "false"})
		} else {
			policyRef = ImplicitDefaultTLSBomRef
			c.emitSSLPolicy(
				b,
				ImplicitDefaultTLSBomRef,
				"GCP Implicit Default SSL Policy (COMPATIBLE / TLS 1.0)",
				"global",
				"COMPATIBLE",
				"TLS_1_0",
				"DEFAULT",
				nil,
				nil,
				true,
				nil,
			)
			props = append(props, cdx.Property{Name: "gcp:tls:uses-implicit-default", Value: "true"})
		}

		b.UpsertComponent(cdx.Component{
			BOMRef:     proxyRef,
			Type:       cdx.ComponentTypeApplication,
			Name:       source.ShortResourceName(proxyRef),
			Properties: &props,
		})
		b.AddDependency(proxyRef, policyRef)

		for _, certURL := range sslCerts {
			certRef := source.NormalizeComputeRef(certURL)
			b.EnsureStubComponent(certRef, source.ShortResourceName(certRef), cdx.ComponentTypeCryptographicAsset, []cdx.Property{
				{Name: cbom.PropAssetType, Value: assetTypeComputeSSLCert},
			})
			b.AddDependency(proxyRef, certRef)
		}
		if certMap != "" {
			normMap := certMap
			if !strings.HasPrefix(normMap, "//") {
				normMap = "//certificatemanager.googleapis.com/" + strings.TrimPrefix(normMap, "/")
			}
			b.EnsureStubComponent(normMap, source.ShortResourceName(normMap), cdx.ComponentTypeApplication, []cdx.Property{
				{Name: cbom.PropAssetType, Value: "certificatemanager.googleapis.com/CertificateMap"},
			})
			b.AddDependency(proxyRef, normMap)
		}
	}

	for _, a := range assets {
		switch a.AssetType {
		case assetTypeServerTLSPolicy:
			c.collectServerTLSPolicy(a, b)
		case assetTypeClientTLSPolicy:
			c.collectClientTLSPolicy(a, b)
		}
	}

	return nil
}

func (c *TLSCollector) collectServerTLSPolicy(a source.RawAsset, b *cbom.Builder) {
	allowOpen, _ := source.GetBool(a.Data, "allowOpen")
	clientValMode := source.GetString(a.Data, "mtlsPolicy", "clientValidationMode")
	trustConfig := source.GetString(a.Data, "mtlsPolicy", "clientValidationTrustConfig")
	hasServerCert := len(source.GetMap(a.Data, "serverCertificate")) > 0
	hasMTLS := len(source.GetMap(a.Data, "mtlsPolicy")) > 0 || clientValMode != ""

	qStatus := catalog.QuantumStatusVulnerable
	if allowOpen {
		qStatus = catalog.QuantumStatusWeak
	}

	props := []cdx.Property{
		{Name: cbom.PropAssetType, Value: assetTypeServerTLSPolicy},
		{Name: cbom.PropQuantumStatus, Value: qStatus},
		{Name: cbom.PropCNSA2Status, Value: catalog.CNSA2StatusNonCompliant},
		{Name: "gcp:tls:allow-open", Value: fmt.Sprintf("%t", allowOpen)},
		{Name: "gcp:tls:mtls", Value: fmt.Sprintf("%t", hasMTLS)},
		{Name: "gcp:tls:server-cert-configured", Value: fmt.Sprintf("%t", hasServerCert)},
	}
	if clientValMode != "" {
		props = append(props, cdx.Property{Name: "gcp:tls:client-validation-mode", Value: clientValMode})
	}
	if a.Location != "" {
		props = append(props, cdx.Property{Name: "gcp:location", Value: a.Location})
	}
	props = append(props, HierarchyProps(a)...)

	b.UpsertComponent(cdx.Component{
		BOMRef: a.Name,
		Type:   cdx.ComponentTypeCryptographicAsset,
		Name:   source.ShortResourceName(a.Name),
		CryptoProperties: &cdx.CryptoProperties{
			AssetType: cdx.CryptoAssetTypeProtocol,
			ProtocolProperties: &cdx.CryptoProtocolProperties{
				Type: cdx.CryptoProtocolTypeTLS,
			},
		},
		Properties: &props,
	})

	if trustConfig != "" {
		normTrust := trustConfig
		if !strings.HasPrefix(normTrust, "//certificatemanager.googleapis.com/") {
			normTrust = "//certificatemanager.googleapis.com/" + strings.TrimPrefix(normTrust, "/")
		}
		b.EnsureStubComponent(normTrust, source.ShortResourceName(normTrust), cdx.ComponentTypeCryptographicAsset, []cdx.Property{
			{Name: cbom.PropAssetType, Value: "certificatemanager.googleapis.com/TrustConfig"},
		})
		b.AddDependency(a.Name, normTrust)
	}
}

func (c *TLSCollector) collectClientTLSPolicy(a source.RawAsset, b *cbom.Builder) {
	sni := source.GetString(a.Data, "sni")
	hasClientCert := len(source.GetMap(a.Data, "clientCertificate")) > 0
	caCount := len(source.GetMapSlice(a.Data, "serverValidationCa"))

	props := []cdx.Property{
		{Name: cbom.PropAssetType, Value: assetTypeClientTLSPolicy},
		{Name: cbom.PropQuantumStatus, Value: catalog.QuantumStatusVulnerable},
		{Name: cbom.PropCNSA2Status, Value: catalog.CNSA2StatusNonCompliant},
		{Name: "gcp:tls:mtls", Value: fmt.Sprintf("%t", hasClientCert)},
		{Name: "gcp:tls:server-validation-ca-count", Value: fmt.Sprintf("%d", caCount)},
	}
	if sni != "" {
		props = append(props, cdx.Property{Name: "gcp:tls:sni", Value: sni})
	}
	if a.Location != "" {
		props = append(props, cdx.Property{Name: "gcp:location", Value: a.Location})
	}
	props = append(props, HierarchyProps(a)...)

	b.UpsertComponent(cdx.Component{
		BOMRef: a.Name,
		Type:   cdx.ComponentTypeCryptographicAsset,
		Name:   source.ShortResourceName(a.Name),
		CryptoProperties: &cdx.CryptoProperties{
			AssetType: cdx.CryptoAssetTypeProtocol,
			ProtocolProperties: &cdx.CryptoProtocolProperties{
				Type: cdx.CryptoProtocolTypeTLS,
			},
		},
		Properties: &props,
	})
}

func (c *TLSCollector) emitSSLPolicy(
	b *cbom.Builder,
	bomRef, name, location, profile, minVerRaw, pqKex string,
	enabledFeatures, customFeatures []string,
	isImplicit bool,
	extraProps []cdx.Property,
) {
	normVer := catalog.NormalizeTLSVersion(minVerRaw)
	pqKex = catalog.NormalizePostQuantumKeyExchange(pqKex)
	suites := catalog.ExpandSSLPolicyCiphers(profile, minVerRaw, enabledFeatures, customFeatures)

	cdxSuites := make([]cdx.CipherSuite, 0, len(suites))
	for _, s := range suites {
		cs := cdx.CipherSuite{Name: s.Name}
		if s.IANAHex != "" {
			ids := []string{s.IANAHex}
			cs.Identifiers = &ids
		}
		cdxSuites = append(cdxSuites, cs)
	}

	// TLS < 1.2 or CBC suites are flagged weak-or-deprecated.
	// Enforced TLS 1.3 without deferred PQC KEX uses X25519MLKEM768 (quantum-safe),
	// whereas TLS 1.2 fallback or DEFERRED PQC KEX remains quantum-vulnerable.
	// Cloud Load Balancer TLS uses X25519MLKEM768 / TLS_AES_128_GCM_SHA256 rather
	// than CNSA 2.0 (ML-KEM-1024 / AES-256), so CNSA 2.0 readiness is non-compliant.
	qStatus := catalog.QuantumStatusVulnerable
	var pqcKexRef string
	switch {
	case catalog.IsLegacyTLS(minVerRaw, suites):
		qStatus = catalog.QuantumStatusWeak
	case normVer == "1.3" && pqKex != "DEFERRED":
		qStatus = catalog.QuantumStatusSafe
		pqcKexRef = b.EnsureAlgorithm(catalog.HybridTLSPQCKEXSpec())
	}

	props := []cdx.Property{
		{Name: cbom.PropAssetType, Value: assetTypeSSLPolicy},
		{Name: cbom.PropQuantumStatus, Value: qStatus},
		{Name: cbom.PropCNSA2Status, Value: catalog.CNSA2StatusNonCompliant},
		{Name: "gcp:tls:profile", Value: strings.ToUpper(profile)},
		{Name: "gcp:tls:min-version", Value: normVer},
		{Name: "gcp:tls:post-quantum-key-exchange", Value: pqKex},
	}
	if pqcKexRef != "" {
		props = append(props, cdx.Property{Name: "gcp:tls:pqc-kex-algorithm", Value: "X25519MLKEM768"})
	}
	if location != "" {
		props = append(props, cdx.Property{Name: "gcp:location", Value: location})
	}
	if isImplicit {
		props = append(props, cdx.Property{Name: "gcp:tls:implicit-default", Value: "true"})
	}
	props = append(props, extraProps...)

	b.UpsertComponent(cdx.Component{
		BOMRef: bomRef,
		Type:   cdx.ComponentTypeCryptographicAsset,
		Name:   name,
		CryptoProperties: &cdx.CryptoProperties{
			AssetType: cdx.CryptoAssetTypeProtocol,
			ProtocolProperties: &cdx.CryptoProtocolProperties{
				Type:         cdx.CryptoProtocolTypeTLS,
				Version:      normVer,
				CipherSuites: &cdxSuites,
			},
		},
		Properties: &props,
	})
	if pqcKexRef != "" {
		b.AddDependency(bomRef, pqcKexRef)
	}
}
