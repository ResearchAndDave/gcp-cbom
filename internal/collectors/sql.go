package collectors

import (
	"fmt"
	"strings"
	"time"

	cdx "github.com/CycloneDX/cyclonedx-go"
	"github.com/ResearchAndDave/gcp-cbom/internal/catalog"
	"github.com/ResearchAndDave/gcp-cbom/internal/cbom"
	"github.com/ResearchAndDave/gcp-cbom/internal/source"
)

// SQLCollector inventories Cloud SQL instances' TLS enforcement settings (sslMode / requireSsl)
// and server CA certificates (serverCaCert).
type SQLCollector struct {
	nowFunc func() time.Time
}

func NewSQLCollector() *SQLCollector {
	return &SQLCollector{nowFunc: func() time.Time { return time.Now().UTC() }}
}

func (c *SQLCollector) Name() string { return "sql" }

func (c *SQLCollector) AssetTypes() []string { return []string{assetTypeSQLInstance} }

func (c *SQLCollector) Collect(assets []source.RawAsset, b *cbom.Builder) error {
	for _, a := range assets {
		if a.AssetType != assetTypeSQLInstance {
			continue
		}

		sslModeRaw := strings.ToUpper(strings.TrimSpace(source.GetString(a.Data, "settings", "ipConfiguration", "sslMode")))
		requireSSL, hasRequireSSL := source.GetBool(a.Data, "settings", "ipConfiguration", "requireSsl")
		dbVer := source.GetString(a.Data, "databaseVersion")
		state := source.GetString(a.Data, "state")

		tlsEnforced := false
		mtls := false
		sslModeLabel := sslModeRaw
		switch sslModeRaw {
		case "ENCRYPTED_ONLY":
			tlsEnforced = true
		case "TRUSTED_CLIENT_CERTIFICATE_REQUIRED":
			tlsEnforced = true
			mtls = true
		case "ALLOW_UNENCRYPTED_AND_ENCRYPTED":
			tlsEnforced = false
		case "":
			if hasRequireSSL && requireSSL {
				tlsEnforced = true
				sslModeLabel = "LEGACY_REQUIRE_SSL"
			} else {
				sslModeLabel = "UNSPECIFIED"
			}
		}

		qStatus := catalog.QuantumStatusVulnerable
		if !tlsEnforced {
			qStatus = catalog.QuantumStatusWeak
		}

		tlsRef := a.Name + "#tls"
		props := []cdx.Property{
			{Name: cbom.PropAssetType, Value: assetTypeSQLInstance},
			{Name: cbom.PropQuantumStatus, Value: qStatus},
			{Name: cbom.PropCNSA2Status, Value: catalog.CNSA2StatusNonCompliant},
			{Name: "gcp:sql:tls-enforced", Value: fmt.Sprintf("%t", tlsEnforced)},
			{Name: "gcp:sql:ssl-mode", Value: sslModeLabel},
		}
		if mtls {
			props = append(props, cdx.Property{Name: "gcp:sql:mtls", Value: "true"})
		}
		if dbVer != "" {
			props = append(props, cdx.Property{Name: "gcp:sql:database-version", Value: dbVer})
		}
		if state != "" {
			props = append(props, cdx.Property{Name: "gcp:sql:state", Value: state})
		}
		if a.Location != "" {
			props = append(props, cdx.Property{Name: "gcp:location", Value: a.Location})
		}
		props = append(props, HierarchyProps(a)...)

		b.UpsertComponent(cdx.Component{
			BOMRef: tlsRef,
			Type:   cdx.ComponentTypeCryptographicAsset,
			Name:   source.ShortResourceName(a.Name) + " (Cloud SQL TLS)",
			CryptoProperties: &cdx.CryptoProperties{
				AssetType: cdx.CryptoAssetTypeProtocol,
				ProtocolProperties: &cdx.CryptoProtocolProperties{
					Type: cdx.CryptoProtocolTypeTLS,
				},
			},
			Properties: &props,
		})

		if serverCA := source.GetMap(a.Data, "serverCaCert"); len(serverCA) > 0 {
			pemBody := source.GetString(serverCA, "cert")
			expTime := source.GetString(serverCA, "expirationTime")
			cn := source.GetString(serverCA, "commonName")
			certRef := a.Name + "#server-ca-cert"
			extra := []cdx.Property{
				{Name: "gcp:cert:role", Value: "cloud-sql-server-ca"},
			}
			if cn != "" {
				extra = append(extra, cdx.Property{Name: "gcp:cert:common-name", Value: cn})
			}
			emitX509Certificate(c.nowFunc, b, certRef, a, pemBody, expTime, "", "", extra)
			b.AddDependency(tlsRef, certRef)
		}

		if len(ExtractCMEKKeys(a.AssetType, a.Data)) > 0 {
			b.AddDependency(a.Name, tlsRef)
		}
	}
	return nil
}

func trimSQLData(data map[string]any) map[string]any {
	out := make(map[string]any)
	if kms := source.GetString(data, "diskEncryptionConfiguration", "kmsKeyName"); kms != "" {
		out["diskEncryptionConfiguration"] = map[string]any{"kmsKeyName": kms}
	}
	if dbVer := source.GetString(data, "databaseVersion"); dbVer != "" {
		out["databaseVersion"] = dbVer
	}
	if state := source.GetString(data, "state"); state != "" {
		out["state"] = state
	}
	if ipCfg := source.GetMap(data, "settings", "ipConfiguration"); len(ipCfg) > 0 {
		trimmedIP := make(map[string]any)
		if sslMode := source.GetString(ipCfg, "sslMode"); sslMode != "" {
			trimmedIP["sslMode"] = sslMode
		}
		if reqSSL, ok := source.GetBool(ipCfg, "requireSsl"); ok {
			trimmedIP["requireSsl"] = reqSSL
		}
		if len(trimmedIP) > 0 {
			out["settings"] = map[string]any{"ipConfiguration": trimmedIP}
		}
	}
	if ca := source.GetMap(data, "serverCaCert"); len(ca) > 0 {
		trimmedCA := make(map[string]any)
		for _, k := range []string{"cert", "commonName", "expirationTime", "sha1Fingerprint"} {
			if v := source.GetString(ca, k); v != "" {
				trimmedCA[k] = v
			}
		}
		if len(trimmedCA) > 0 {
			out["serverCaCert"] = trimmedCA
		}
	}
	return out
}
