package collectors

import (
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"math"
	"strings"
	"time"

	cdx "github.com/CycloneDX/cyclonedx-go"
	"github.com/ResearchAndDave/gcp-cbom/internal/catalog"
	"github.com/ResearchAndDave/gcp-cbom/internal/cbom"
	"github.com/ResearchAndDave/gcp-cbom/internal/source"
)

const (
	assetTypeComputeSSLCert  = "compute.googleapis.com/SslCertificate"
	assetTypeCertManagerCert = "certificatemanager.googleapis.com/Certificate"
	assetTypePrivateCA       = "privateca.googleapis.com/CertificateAuthority"
	assetTypePrivateCACert   = "privateca.googleapis.com/Certificate"
)

// PKICollector inventories Compute SSL Certificates, Certificate Manager Certificates,
// and Private CA (CAS) Authorities and issued Certificates.
type PKICollector struct {
	nowFunc func() time.Time
}

func NewPKICollector() *PKICollector {
	return &PKICollector{nowFunc: func() time.Time { return time.Now().UTC() }}
}

func (c *PKICollector) Name() string { return "pki" }

func (c *PKICollector) AssetTypes() []string {
	return []string{
		assetTypeComputeSSLCert,
		assetTypeCertManagerCert,
		assetTypePrivateCA,
		assetTypePrivateCACert,
	}
}

func (c *PKICollector) Collect(assets []source.RawAsset, b *cbom.Builder) error {
	for _, a := range assets {
		switch a.AssetType {
		case assetTypeComputeSSLCert:
			c.collectComputeSSLCert(a, b)
		case assetTypeCertManagerCert:
			c.collectCertManagerCert(a, b)
		case assetTypePrivateCA:
			c.collectPrivateCA(a, b)
		case assetTypePrivateCACert:
			c.collectPrivateCACert(a, b)
		}
	}
	return nil
}

func (c *PKICollector) collectComputeSSLCert(a source.RawAsset, b *cbom.Builder) {
	ref := source.NormalizeComputeRef(a.Name)
	pemBody := source.GetString(a.Data, "certificate")
	certType := source.GetString(a.Data, "type")
	expireTime := source.GetString(a.Data, "expireTime")
	domains := source.GetStringSlice(a.Data, "managed", "domains")
	if len(domains) == 0 {
		domains = source.GetStringSlice(a.Data, "subjectAlternativeNames")
	}

	var props []cdx.Property
	if certType != "" {
		props = append(props, cdx.Property{Name: "gcp:cert:managed-type", Value: certType})
	}
	if len(domains) > 0 {
		props = append(props, cdx.Property{Name: "gcp:cert:domains", Value: strings.Join(domains, ",")})
	}
	c.emitCertificate(b, ref, a, pemBody, expireTime, "", "", props)
}

func (c *PKICollector) collectCertManagerCert(a source.RawAsset, b *cbom.Builder) {
	pemBody := source.GetString(a.Data, "pemCertificate")
	if pemBody == "" {
		pemBody = source.GetString(a.Data, "selfManaged", "pemCertificate")
	}
	expireTime := source.GetString(a.Data, "expireTime")
	san := source.GetStringSlice(a.Data, "sanDnsnames")
	if len(san) == 0 {
		san = source.GetStringSlice(a.Data, "managed", "domains")
	}
	scope := source.GetString(a.Data, "scope")

	var props []cdx.Property
	if len(san) > 0 {
		props = append(props, cdx.Property{Name: "gcp:cert:domains", Value: strings.Join(san, ",")})
	}
	if scope != "" {
		props = append(props, cdx.Property{Name: "gcp:cert:scope", Value: scope})
	}
	c.emitCertificate(b, a.Name, a, pemBody, expireTime, "", "", props)
}

func (c *PKICollector) collectPrivateCA(a source.RawAsset, b *cbom.Builder) {
	caChain := source.GetStringSlice(a.Data, "pemCaCertificates")
	pemBody := ""
	if len(caChain) > 0 {
		pemBody = caChain[0]
	}
	kmsKeyVer := source.GetString(a.Data, "keySpec", "cloudKmsKeyVersion")
	keySpecAlg := source.GetString(a.Data, "keySpec", "algorithm")
	caType := source.GetString(a.Data, "type")
	caState := source.GetString(a.Data, "state")

	var props []cdx.Property
	if caType != "" {
		props = append(props, cdx.Property{Name: "gcp:cas:ca-type", Value: caType})
	}
	if caState != "" {
		props = append(props, cdx.Property{Name: "gcp:cas:state", Value: caState})
	}
	c.emitCertificate(b, a.Name, a, pemBody, "", kmsKeyVer, keySpecAlg, props)
}

func (c *PKICollector) collectPrivateCACert(a source.RawAsset, b *cbom.Builder) {
	pemBody := source.GetString(a.Data, "pemCertificate")
	if pemBody == "" {
		chain := source.GetStringSlice(a.Data, "pemCertificates")
		if len(chain) > 0 {
			pemBody = chain[0]
		}
	}
	var props []cdx.Property
	if rev := source.GetMap(a.Data, "revocationDetails"); len(rev) > 0 {
		props = append(props, cdx.Property{Name: "gcp:cas:revoked", Value: "true"})
	}
	c.emitCertificate(b, a.Name, a, pemBody, "", "", "", props)
}

func (c *PKICollector) emitCertificate(
	b *cbom.Builder,
	bomRef string,
	asset source.RawAsset,
	pemBody, fallbackExpireTime, kmsKeyVer, fallbackKeySpecAlg string,
	extraProps []cdx.Property,
) {
	emitX509Certificate(c.nowFunc, b, bomRef, asset, pemBody, fallbackExpireTime, kmsKeyVer, fallbackKeySpecAlg, extraProps)
}

func emitX509Certificate(
	nowFunc func() time.Time,
	b *cbom.Builder,
	bomRef string,
	asset source.RawAsset,
	pemBody, fallbackExpireTime, kmsKeyVer, fallbackKeySpecAlg string,
	extraProps []cdx.Property,
) {
	if nowFunc == nil {
		nowFunc = func() time.Time { return time.Now().UTC() }
	}
	assetType := asset.AssetType
	location := asset.Location
	hierProps := HierarchyProps(asset)

	props := []cdx.Property{
		{Name: cbom.PropAssetType, Value: assetType},
	}
	if location != "" {
		props = append(props, cdx.Property{Name: "gcp:location", Value: location})
	}
	props = append(props, hierProps...)
	props = append(props, extraProps...)

	certProps := &cdx.CertificateProperties{
		CertificateFormat:    "X.509",
		CertificateExtension: "pem",
	}

	parsed := parseFirstX509PEM(pemBody)
	qStatus := catalog.QuantumStatusUnknown
	cnsa2Status := catalog.CNSA2StatusUnknown

	if parsed != nil {
		certProps.SubjectName = parsed.Subject.String()
		certProps.IssuerName = parsed.Issuer.String()
		certProps.NotValidBefore = parsed.NotBefore.UTC().Format(time.RFC3339)
		certProps.NotValidAfter = parsed.NotAfter.UTC().Format(time.RFC3339)

		sigSpec := catalog.LookupX509SignatureAlgorithm(parsed.SignatureAlgorithm)
		sigAlgRef := b.EnsureAlgorithm(sigSpec)
		certProps.SignatureAlgorithmRef = cdx.BOMReference(sigAlgRef)

		pubSpec, pubBits, pubDesc := catalog.LookupX509PublicKeyAlgorithm(parsed.PublicKey)
		pubAlgRef := b.EnsureAlgorithm(pubSpec)

		pubKeyRef := bomRef + "#public-key"
		pubKeyProps := []cdx.Property{
			{Name: cbom.PropAssetType, Value: assetType},
			{Name: cbom.PropQuantumStatus, Value: pubSpec.QuantumStatus},
			{Name: cbom.PropCNSA2Status, Value: pubSpec.CNSA2Status},
		}
		pubKeyProps = append(pubKeyProps, hierProps...)
		matProps := &cdx.RelatedCryptoMaterialProperties{
			Type:         cdx.RelatedCryptoMaterialTypePublicKey,
			AlgorithmRef: cdx.BOMReference(pubAlgRef),
		}
		if pubBits > 0 {
			matProps.Size = &pubBits
		}
		b.UpsertComponent(cdx.Component{
			BOMRef: pubKeyRef,
			Type:   cdx.ComponentTypeCryptographicAsset,
			Name:   source.ShortResourceName(bomRef) + " (" + pubDesc + ")",
			CryptoProperties: &cdx.CryptoProperties{
				AssetType:                       cdx.CryptoAssetTypeRelatedCryptoMaterial,
				RelatedCryptoMaterialProperties: matProps,
			},
			Properties: &pubKeyProps,
		})
		b.AddDependency(pubKeyRef, pubAlgRef)
		b.AddDependency(bomRef, pubKeyRef)
		b.AddDependency(bomRef, sigAlgRef)
		certProps.SubjectPublicKeyRef = cdx.BOMReference(pubKeyRef)

		qStatus = catalog.WorstQuantumStatus(sigSpec.QuantumStatus, pubSpec.QuantumStatus)
		cnsa2Status = catalog.WorstCNSA2Status(sigSpec.CNSA2Status, pubSpec.CNSA2Status)

		now := nowFunc()
		daysLeft := int(math.Floor(parsed.NotAfter.UTC().Sub(now).Hours() / 24))
		props = append(props,
			cdx.Property{Name: "gcp:cert:pem-available", Value: "true"},
			cdx.Property{Name: cbom.PropCertSerialNumber, Value: parsed.SerialNumber.Text(16)},
			cdx.Property{Name: "gcp:cert:expired", Value: fmt.Sprintf("%t", now.After(parsed.NotAfter.UTC()))},
			cdx.Property{Name: "gcp:cert:days-until-expiry", Value: fmt.Sprintf("%d", daysLeft)},
		)
	} else {
		props = append(props, cdx.Property{Name: "gcp:cert:pem-available", Value: "false"})
		if fallbackExpireTime != "" {
			certProps.NotValidAfter = fallbackExpireTime
			if exp, err := time.Parse(time.RFC3339, fallbackExpireTime); err == nil {
				now := nowFunc()
				daysLeft := int(math.Floor(exp.UTC().Sub(now).Hours() / 24))
				props = append(props,
					cdx.Property{Name: "gcp:cert:expired", Value: fmt.Sprintf("%t", now.After(exp.UTC()))},
					cdx.Property{Name: "gcp:cert:days-until-expiry", Value: fmt.Sprintf("%d", daysLeft)},
				)
			}
		}
		if fallbackKeySpecAlg != "" {
			spec := catalog.LookupKMSAlgorithm(fallbackKeySpecAlg)
			algRef := b.EnsureAlgorithm(spec)
			b.AddDependency(bomRef, algRef)
			qStatus = spec.QuantumStatus
			cnsa2Status = spec.CNSA2Status
		}
	}

	if kmsKeyVer != "" {
		normKMS := source.NormalizeKMSRef(kmsKeyVer)
		b.EnsureStubComponent(normKMS, source.ShortResourceName(normKMS), cdx.ComponentTypeCryptographicAsset, []cdx.Property{
			{Name: cbom.PropAssetType, Value: assetTypeKMSCryptoKeyVersion},
		})
		b.AddDependency(bomRef, normKMS)
		props = append(props, cdx.Property{Name: "gcp:cas:kms-key-version", Value: normKMS})
	}

	props = append(props,
		cdx.Property{Name: cbom.PropQuantumStatus, Value: qStatus},
		cdx.Property{Name: cbom.PropCNSA2Status, Value: cnsa2Status},
	)

	b.UpsertComponent(cdx.Component{
		BOMRef: bomRef,
		Type:   cdx.ComponentTypeCryptographicAsset,
		Name:   source.ShortResourceName(bomRef),
		CryptoProperties: &cdx.CryptoProperties{
			AssetType:             cdx.CryptoAssetTypeCertificate,
			CertificateProperties: certProps,
		},
		Properties: &props,
	})
}

func parseFirstX509PEM(pemBody string) *x509.Certificate {
	rest := []byte(strings.TrimSpace(pemBody))
	for len(rest) > 0 {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			return nil
		}
		if block.Type == "CERTIFICATE" {
			cert, err := x509.ParseCertificate(block.Bytes)
			if err == nil {
				return cert
			}
		}
	}
	return nil
}
