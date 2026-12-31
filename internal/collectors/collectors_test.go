package collectors

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"testing"
	"time"

	cdx "github.com/CycloneDX/cyclonedx-go"
	"github.com/ResearchAndDave/gcp-cbom/internal/catalog"
	"github.com/ResearchAndDave/gcp-cbom/internal/cbom"
	"github.com/ResearchAndDave/gcp-cbom/internal/source"
)

func TestKMSCollector(t *testing.T) {
	assets := []source.RawAsset{
		{
			Name:      "//cloudkms.googleapis.com/projects/p1/locations/us/keyRings/r1/cryptoKeys/k1",
			AssetType: "cloudkms.googleapis.com/CryptoKey",
			Location:  "us",
			Data: map[string]any{
				"purpose":        "ASYMMETRIC_SIGN",
				"rotationPeriod": "7776000s",
				"versionTemplate": map[string]any{
					"algorithm":       "PQ_SIGN_ML_DSA_65",
					"protectionLevel": "SOFTWARE",
				},
			},
		},
		{
			Name:      "//cloudkms.googleapis.com/projects/p1/locations/us/keyRings/r1/cryptoKeys/k1/cryptoKeyVersions/1",
			AssetType: "cloudkms.googleapis.com/CryptoKeyVersion",
			Location:  "us",
			Data: map[string]any{
				"state":           "ENABLED",
				"algorithm":       "PQ_SIGN_ML_DSA_65",
				"protectionLevel": "SOFTWARE",
				"createTime":      "2026-06-01T00:00:00Z",
			},
		},
	}

	b := cbom.NewBuilder()
	if err := NewKMSCollector().Collect(assets, b); err != nil {
		t.Fatalf("KMS Collect failed: %v", err)
	}
	bom := b.Build("projects/p1", "test")
	comps := indexComponents(bom)

	ver, ok := comps["//cloudkms.googleapis.com/projects/p1/locations/us/keyRings/r1/cryptoKeys/k1/cryptoKeyVersions/1"]
	if !ok {
		t.Fatalf("missing CryptoKeyVersion component")
	}
	if ver.CryptoProperties.RelatedCryptoMaterialProperties.State != cdx.CryptoKeyStateActive {
		t.Fatalf("expected active state, got %s", ver.CryptoProperties.RelatedCryptoMaterialProperties.State)
	}
	if cbom.GetProperty(ver, cbom.PropQuantumStatus) != catalog.QuantumStatusSafe {
		t.Fatalf("expected quantum-safe status for ML-DSA-65")
	}
	if cbom.GetProperty(ver, cbom.PropCNSA2Status) != catalog.CNSA2StatusNonCompliant {
		t.Fatalf("expected ML-DSA-65 to be CNSA 2.0 non-compliant, got %q", cbom.GetProperty(ver, cbom.PropCNSA2Status))
	}
	if _, ok := comps["alg:ml-dsa-65"]; !ok {
		t.Fatalf("expected alg:ml-dsa-65 algorithm component")
	}
	keyComp, ok := comps["//cloudkms.googleapis.com/projects/p1/locations/us/keyRings/r1/cryptoKeys/k1"]
	if !ok {
		t.Fatalf("missing CryptoKey component")
	}
	if cbom.GetProperty(keyComp, cbom.PropQuantumStatus) != catalog.QuantumStatusSafe {
		t.Fatalf("expected CryptoKey to carry quantum-safe status, got %q", cbom.GetProperty(keyComp, cbom.PropQuantumStatus))
	}
	if cbom.GetProperty(keyComp, cbom.PropCNSA2Status) != catalog.CNSA2StatusNonCompliant {
		t.Fatalf("expected CryptoKey to carry CNSA 2.0 non-compliant status, got %q", cbom.GetProperty(keyComp, cbom.PropCNSA2Status))
	}
}

func TestPKICollectorDynamicCertsAndFallback(t *testing.T) {
	validPEM := generateTestCertPEM(t, false, false)
	expiredWeakPEM := generateTestCertPEM(t, true, true)

	assets := []source.RawAsset{
		{
			Name:      "//compute.googleapis.com/projects/p1/global/sslCertificates/valid-ecdsa",
			AssetType: "compute.googleapis.com/SslCertificate",
			Location:  "global",
			Data:      map[string]any{"certificate": validPEM, "type": "SELF_MANAGED"},
		},
		{
			Name:      "//privateca.googleapis.com/projects/p1/locations/us/caPools/pool1/certificateAuthorities/ca1",
			AssetType: "privateca.googleapis.com/CertificateAuthority",
			Location:  "us",
			Data: map[string]any{
				"pemCaCertificates": []any{expiredWeakPEM},
				"keySpec": map[string]any{
					"cloudKmsKeyVersion": "projects/p1/locations/us/keyRings/r1/cryptoKeys/k1/cryptoKeyVersions/1",
				},
			},
		},
		{
			Name:      "//certificatemanager.googleapis.com/projects/p1/locations/global/certificates/managed-no-pem",
			AssetType: "certificatemanager.googleapis.com/Certificate",
			Location:  "global",
			Data: map[string]any{
				"expireTime":  "2028-01-01T00:00:00Z",
				"sanDnsnames": []any{"app.example.com"},
			},
		},
	}

	b := cbom.NewBuilder()
	if err := NewPKICollector().Collect(assets, b); err != nil {
		t.Fatalf("PKI Collect failed: %v", err)
	}
	bom := b.Build("projects/p1", "test")
	comps := indexComponents(bom)

	validComp := comps["//compute.googleapis.com/projects/p1/global/sslCertificates/valid-ecdsa"]
	if cbom.GetProperty(validComp, "gcp:cert:pem-available") != "true" {
		t.Fatalf("expected pem-available=true on valid cert")
	}
	if cbom.GetProperty(validComp, "gcp:cert:expired") != "false" {
		t.Fatalf("expected expired=false on valid cert")
	}
	if validComp.CryptoProperties.CertificateProperties.SubjectName == "" {
		t.Fatalf("expected parsed SubjectName")
	}

	expiredComp := comps["//privateca.googleapis.com/projects/p1/locations/us/caPools/pool1/certificateAuthorities/ca1"]
	if cbom.GetProperty(expiredComp, "gcp:cert:expired") != "true" {
		t.Fatalf("expected expired=true on expired CA cert")
	}
	if cbom.GetProperty(expiredComp, cbom.PropQuantumStatus) != catalog.QuantumStatusWeak {
		t.Fatalf("expected weak status for RSA-1024 cert, got %s", cbom.GetProperty(expiredComp, cbom.PropQuantumStatus))
	}

	noPEM := comps["//certificatemanager.googleapis.com/projects/p1/locations/global/certificates/managed-no-pem"]
	if cbom.GetProperty(noPEM, "gcp:cert:pem-available") != "false" {
		t.Fatalf("expected pem-available=false on managed cert without PEM")
	}
}

func TestTLSAndVPNAndCMEKCollectors(t *testing.T) {
	assets := []source.RawAsset{
		{
			Name:      "//compute.googleapis.com/projects/p1/global/sslPolicies/strict-pol",
			AssetType: "compute.googleapis.com/SslPolicy",
			Data:      map[string]any{"profile": "RESTRICTED", "minTlsVersion": "TLS_1_2"},
		},
		{
			Name:      "//compute.googleapis.com/projects/p1/global/targetHttpsProxies/proxy-with-pol",
			AssetType: "compute.googleapis.com/TargetHttpsProxy",
			Data:      map[string]any{"sslPolicy": "https://www.googleapis.com/compute/v1/projects/p1/global/sslPolicies/strict-pol"},
		},
		{
			Name:      "//compute.googleapis.com/projects/p1/global/targetSslProxies/proxy-no-pol",
			AssetType: "compute.googleapis.com/TargetSslProxy",
			Data:      map[string]any{},
		},
		{
			Name:      "//compute.googleapis.com/projects/p1/regions/us-central1/vpnTunnels/t-ikev1",
			AssetType: "compute.googleapis.com/VpnTunnel",
			Data:      map[string]any{"ikeVersion": float64(1), "status": "ESTABLISHED"},
		},
		{
			Name:      "//storage.googleapis.com/my-bucket",
			AssetType: "storage.googleapis.com/Bucket",
			Data:      map[string]any{"encryption": map[string]any{"defaultKmsKeyName": "projects/p1/locations/us/keyRings/r1/cryptoKeys/k1"}},
		},
		{
			Name:      "//bigquery.googleapis.com/projects/p1/datasets/ds1",
			AssetType: "bigquery.googleapis.com/Dataset",
			Data:      map[string]any{"defaultEncryptionConfiguration": map[string]any{"kmsKeyName": "projects/p1/locations/us/keyRings/r1/cryptoKeys/k1"}},
		},
		{
			Name:      "//sqladmin.googleapis.com/projects/p1/instances/pg1",
			AssetType: "sqladmin.googleapis.com/Instance",
			Data:      map[string]any{"diskEncryptionConfiguration": map[string]any{"kmsKeyName": "projects/p1/locations/us/keyRings/r1/cryptoKeys/k1"}},
		},
		{
			Name:      "//compute.googleapis.com/projects/p1/zones/us-a/disks/d1",
			AssetType: "compute.googleapis.com/Disk",
			Data:      map[string]any{"diskEncryptionKey": map[string]any{"kmsKeyName": "projects/p1/locations/us/keyRings/r1/cryptoKeys/k1/cryptoKeyVersions/1"}},
		},
		{
			Name:      "//container.googleapis.com/projects/p1/locations/us/clusters/gke1",
			AssetType: "container.googleapis.com/Cluster",
			Data:      map[string]any{"databaseEncryption": map[string]any{"state": "ENCRYPTED", "keyName": "projects/p1/locations/us/keyRings/r1/cryptoKeys/k1"}},
		},
	}

	b := cbom.NewBuilder()
	for _, col := range []Collector{NewTLSCollector(), NewVPNCollector(), NewCMEKCollector()} {
		if err := col.Collect(assets, b); err != nil {
			t.Fatalf("%s Collect failed: %v", col.Name(), err)
		}
	}
	bom := b.Build("projects/p1", "test")
	comps := indexComponents(bom)
	deps := indexDeps(bom)

	if _, ok := comps[ImplicitDefaultTLSBomRef]; !ok {
		t.Fatalf("expected implicit default TLS 1.0 component for unattached proxy")
	}
	if !hasDep(deps, "//compute.googleapis.com/projects/p1/global/targetSslProxies/proxy-no-pol", ImplicitDefaultTLSBomRef) {
		t.Fatalf("expected proxy-no-pol -> implicit default TLS dependency")
	}
	if !hasDep(deps, "//compute.googleapis.com/projects/p1/global/targetHttpsProxies/proxy-with-pol", "//compute.googleapis.com/projects/p1/global/sslPolicies/strict-pol") {
		t.Fatalf("expected proxy-with-pol -> strict-pol dependency")
	}
	if cbom.GetProperty(comps["//compute.googleapis.com/projects/p1/regions/us-central1/vpnTunnels/t-ikev1"], cbom.PropQuantumStatus) != catalog.QuantumStatusWeak {
		t.Fatalf("expected IKEv1 tunnel to be weak-or-deprecated")
	}

	expectedKMS := "//cloudkms.googleapis.com/projects/p1/locations/us/keyRings/r1/cryptoKeys/k1"
	for _, res := range []string{
		"//storage.googleapis.com/my-bucket",
		"//bigquery.googleapis.com/projects/p1/datasets/ds1",
		"//sqladmin.googleapis.com/projects/p1/instances/pg1",
		"//container.googleapis.com/projects/p1/locations/us/clusters/gke1",
	} {
		if !hasDep(deps, res, expectedKMS) {
			t.Fatalf("expected CMEK dependency %s -> %s", res, expectedKMS)
		}
	}
	if !hasDep(deps, "//compute.googleapis.com/projects/p1/zones/us-a/disks/d1", expectedKMS+"/cryptoKeyVersions/1") {
		t.Fatalf("expected disk CMEK dependency to CryptoKeyVersion")
	}
}

func TestFilterAndTrimAndHierarchyProps(t *testing.T) {
	filter := FilterAndTrim(DefaultCollectors())

	// Non-CMEK disk should be dropped
	nonCMEK := source.RawAsset{
		Name:      "//compute.googleapis.com/projects/p1/zones/us-a/disks/plain",
		AssetType: "compute.googleapis.com/Disk",
		Data:      map[string]any{"sizeGb": "100"},
	}
	if _, keep := filter(nonCMEK); keep {
		t.Fatalf("expected non-CMEK disk to be dropped by FilterAndTrim")
	}

	// CMEK GKE cluster should be kept and trimmed of unrelated fields
	cmekCluster := source.RawAsset{
		Name:      "//container.googleapis.com/projects/p1/locations/us/clusters/gke1",
		AssetType: "container.googleapis.com/Cluster",
		Ancestors: []string{"projects/111", "folders/222", "organizations/999"},
		Data: map[string]any{
			"nodePools":          []any{"huge-unrelated-data"},
			"databaseEncryption": map[string]any{"state": "ENCRYPTED", "keyName": "projects/p1/locations/us/keyRings/r/cryptoKeys/k"},
		},
	}
	trimmed, keep := filter(cmekCluster)
	if !keep {
		t.Fatalf("expected CMEK cluster to be kept")
	}
	if _, hasNodePools := trimmed.Data["nodePools"]; hasNodePools {
		t.Fatalf("expected nodePools to be trimmed from CMEK cluster payload")
	}
	if got := ExtractCMEKKey(trimmed.AssetType, trimmed.Data); got == "" {
		t.Fatalf("expected trimmed CMEK key to remain intact")
	}

	projAsset := source.RawAsset{
		Name:      "//cloudresourcemanager.googleapis.com/projects/111",
		AssetType: AssetTypeProject,
		Data:      map[string]any{"projectId": "p1", "projectNumber": "111", "labels": map[string]any{"a": "b"}},
	}
	trimmedProj, keepProj := filter(projAsset)
	if !keepProj {
		t.Fatalf("expected Project asset to be kept by FilterAndTrim")
	}
	if _, hasLabels := trimmedProj.Data["labels"]; hasLabels {
		t.Fatalf("expected non-ID fields to be trimmed from Project payload")
	}

	b := cbom.NewBuilder()
	if err := NewCMEKCollector().Collect([]source.RawAsset{trimmed}, b); err != nil {
		t.Fatalf("CMEK Collect failed: %v", err)
	}
	bom := b.Build("organizations/999", "test")
	comps := indexComponents(bom)
	gkeComp := comps[cmekCluster.Name]
	if cbom.GetProperty(gkeComp, "gcp:project") != "p1" ||
		cbom.GetProperty(gkeComp, "gcp:organization") != "999" ||
		cbom.GetProperty(gkeComp, "gcp:folders") != "222" {
		t.Fatalf("missing hierarchy properties on component: %+v", gkeComp.Properties)
	}
}

func TestSQLCollector(t *testing.T) {
	caPEM := generateTestCertPEM(t, false, false)
	assets := []source.RawAsset{
		{
			Name:      "//sqladmin.googleapis.com/projects/p1/instances/open-pg",
			AssetType: assetTypeSQLInstance,
			Location:  "us-central1",
			Ancestors: []string{"projects/111", "organizations/999"},
			Data: map[string]any{
				"databaseVersion": "POSTGRES_15",
				"state":           "RUNNABLE",
				"settings": map[string]any{
					"tier":            "db-custom-2-7680",
					"ipConfiguration": map[string]any{"sslMode": "ALLOW_UNENCRYPTED_AND_ENCRYPTED"},
				},
				"serverCaCert": map[string]any{
					"cert":           caPEM,
					"commonName":     "C=US, O=Google, CN=Google Cloud SQL Server CA",
					"expirationTime": "2035-01-01T00:00:00Z",
				},
			},
		},
		{
			Name:      "//sqladmin.googleapis.com/projects/p1/instances/mtls-pg",
			AssetType: assetTypeSQLInstance,
			Location:  "us-central1",
			Ancestors: []string{"projects/111", "organizations/999"},
			Data: map[string]any{
				"settings": map[string]any{
					"ipConfiguration": map[string]any{"sslMode": "TRUSTED_CLIENT_CERTIFICATE_REQUIRED"},
				},
			},
		},
	}

	sqlFilter := FilterAndTrim([]Collector{NewSQLCollector()})
	trimmedSQL, keep := sqlFilter(assets[0])
	if !keep {
		t.Fatalf("expected SQL instance to be kept when sql collector is active")
	}
	if _, hasTier := source.GetMap(trimmedSQL.Data, "settings")["tier"]; hasTier {
		t.Fatalf("expected unrelated tier field to be trimmed")
	}
	cmekOnlyFilter := FilterAndTrim([]Collector{NewCMEKCollector()})
	if _, keepCMEKOnly := cmekOnlyFilter(assets[0]); keepCMEKOnly {
		t.Fatalf("expected non-CMEK SQL instance to be dropped when only cmek collector is active")
	}

	b := cbom.NewBuilder()
	if err := NewSQLCollector().Collect([]source.RawAsset{trimmedSQL, assets[1]}, b); err != nil {
		t.Fatalf("SQL Collect failed: %v", err)
	}
	bom := b.Build("projects/p1", "test")
	comps := indexComponents(bom)
	deps := indexDeps(bom)

	openTLS := comps["//sqladmin.googleapis.com/projects/p1/instances/open-pg#tls"]
	if cbom.GetProperty(openTLS, "gcp:sql:tls-enforced") != "false" || cbom.GetProperty(openTLS, cbom.PropQuantumStatus) != catalog.QuantumStatusWeak {
		t.Fatalf("expected unenforced SQL TLS to be weak, props=%+v", openTLS.Properties)
	}
	caCertRef := "//sqladmin.googleapis.com/projects/p1/instances/open-pg#server-ca-cert"
	if _, ok := comps[caCertRef]; !ok {
		t.Fatalf("expected parsed server-ca-cert component")
	}
	if !hasDep(deps, openTLS.BOMRef, caCertRef) {
		t.Fatalf("expected dependency %s -> %s", openTLS.BOMRef, caCertRef)
	}

	mtls := comps["//sqladmin.googleapis.com/projects/p1/instances/mtls-pg#tls"]
	if cbom.GetProperty(mtls, "gcp:sql:tls-enforced") != "true" || cbom.GetProperty(mtls, "gcp:sql:mtls") != "true" {
		t.Fatalf("expected mTLS SQL properties, got %+v", mtls.Properties)
	}
}

func TestExpandedCMEKServices(t *testing.T) {
	key1 := "projects/p1/locations/us/keyRings/r1/cryptoKeys/k1"
	key2 := "projects/p1/locations/europe/keyRings/r2/cryptoKeys/k2"

	assets := []source.RawAsset{
		{
			Name:      "//secretmanager.googleapis.com/projects/p1/secrets/s-auto",
			AssetType: assetTypeSecret,
			Data: map[string]any{
				"replication": map[string]any{
					"automatic": map[string]any{"customerManagedEncryption": map[string]any{"kmsKeyName": key1}},
				},
			},
		},
		{
			Name:      "//secretmanager.googleapis.com/projects/p1/secrets/s-multi",
			AssetType: assetTypeSecret,
			Data: map[string]any{
				"replication": map[string]any{
					"userManaged": map[string]any{
						"replicas": []any{
							map[string]any{"location": "us-central1", "customerManagedEncryption": map[string]any{"kmsKeyName": key1}},
							map[string]any{"location": "europe-west1", "customerManagedEncryption": map[string]any{"kmsKeyName": key2}},
						},
					},
				},
			},
		},
		{
			Name:      "//artifactregistry.googleapis.com/projects/p1/locations/us/repositories/repo1",
			AssetType: assetTypeArtifactRepo,
			Data:      map[string]any{"kmsKeyName": key1},
		},
		{
			Name:      "//logging.googleapis.com/projects/p1/locations/global/buckets/bkt1",
			AssetType: assetTypeLoggingLogBucket,
			Data:      map[string]any{"cmekSettings": map[string]any{"kmsKeyName": key1}},
		},
		{
			Name:      "//pubsub.googleapis.com/projects/p1/topics/top1",
			AssetType: assetTypePubSubTopic,
			Data:      map[string]any{"kmsKeyName": key1},
		},
		{
			Name:      "//spanner.googleapis.com/projects/p1/instances/inst1/databases/db1",
			AssetType: assetTypeSpannerDB,
			Data:      map[string]any{"encryptionConfig": map[string]any{"kmsKeyNames": []any{key1, key2}}},
		},
		{
			Name:      "//run.googleapis.com/projects/p1/locations/us-central1/services/svc-v2",
			AssetType: assetTypeCloudRunService,
			Data:      map[string]any{"template": map[string]any{"encryptionKey": key1}},
		},
		{
			Name:      "//run.googleapis.com/projects/p1/locations/us-central1/services/svc-v1",
			AssetType: assetTypeCloudRunService,
			Data: map[string]any{
				"spec": map[string]any{
					"template": map[string]any{
						"metadata": map[string]any{
							"annotations": map[string]any{"run.googleapis.com/encryption-key": key1},
						},
					},
				},
			},
		},
		{
			Name:      "//pubsub.googleapis.com/projects/p1/topics/no-cmek",
			AssetType: assetTypePubSubTopic,
			Data:      map[string]any{"name": "no-cmek"},
		},
	}

	filter := FilterAndTrim([]Collector{NewCMEKCollector()})
	var kept []source.RawAsset
	for _, a := range assets {
		if trimmed, ok := filter(a); ok {
			kept = append(kept, trimmed)
		}
	}
	if len(kept) != 8 {
		t.Fatalf("expected 8 CMEK assets kept (1 dropped), got %d", len(kept))
	}

	b := cbom.NewBuilder()
	if err := NewCMEKCollector().Collect(kept, b); err != nil {
		t.Fatalf("CMEK Collect failed: %v", err)
	}
	bom := b.Build("projects/p1", "test")
	comps := indexComponents(bom)
	deps := indexDeps(bom)

	norm1 := source.NormalizeKMSRef(key1)
	norm2 := source.NormalizeKMSRef(key2)
	for _, a := range kept {
		if !hasDep(deps, a.Name, norm1) {
			t.Fatalf("expected CMEK dependency %s -> %s", a.Name, norm1)
		}
	}
	if !hasDep(deps, "//secretmanager.googleapis.com/projects/p1/secrets/s-multi", norm2) {
		t.Fatalf("expected multi-replica secret dependency to %s", norm2)
	}
	if !hasDep(deps, "//spanner.googleapis.com/projects/p1/instances/inst1/databases/db1", norm2) {
		t.Fatalf("expected multi-key spanner dependency to %s", norm2)
	}
	if comps["//run.googleapis.com/projects/p1/locations/us-central1/services/svc-v2"].Type != cdx.ComponentTypeApplication {
		t.Fatalf("expected Cloud Run service component type Application")
	}
}

func TestNetworkSecurityTLSPolicies(t *testing.T) {
	assets := []source.RawAsset{
		{
			Name:      "//networksecurity.googleapis.com/projects/p1/locations/global/serverTlsPolicies/srv-open",
			AssetType: assetTypeServerTLSPolicy,
			Location:  "global",
			Data: map[string]any{
				"allowOpen": true,
				"mtlsPolicy": map[string]any{
					"clientValidationMode":        "ALLOW_INVALID_OR_MISSING_CLIENT_CERT",
					"clientValidationTrustConfig": "projects/p1/locations/global/trustConfigs/tc1",
				},
			},
		},
		{
			Name:      "//networksecurity.googleapis.com/projects/p1/locations/global/clientTlsPolicies/cli-mtls",
			AssetType: assetTypeClientTLSPolicy,
			Location:  "global",
			Data: map[string]any{
				"sni":               "internal.svc.local",
				"clientCertificate": map[string]any{"certificateProviderInstance": map[string]any{"pluginInstance": "google_cloud_private_spiffe"}},
				"serverValidationCa": []any{
					map[string]any{"grpcEndpoint": map[string]any{"targetUri": "unix:/run/spire"}},
				},
			},
		},
	}

	b := cbom.NewBuilder()
	if err := NewTLSCollector().Collect(assets, b); err != nil {
		t.Fatalf("TLS Collect failed: %v", err)
	}
	bom := b.Build("projects/p1", "test")
	comps := indexComponents(bom)
	deps := indexDeps(bom)

	srv := comps["//networksecurity.googleapis.com/projects/p1/locations/global/serverTlsPolicies/srv-open"]
	if cbom.GetProperty(srv, cbom.PropQuantumStatus) != catalog.QuantumStatusWeak || cbom.GetProperty(srv, "gcp:tls:allow-open") != "true" {
		t.Fatalf("expected allowOpen ServerTlsPolicy to be weak, got %+v", srv.Properties)
	}
	if !hasDep(deps, srv.BOMRef, "//certificatemanager.googleapis.com/projects/p1/locations/global/trustConfigs/tc1") {
		t.Fatalf("expected ServerTlsPolicy -> TrustConfig dependency")
	}

	cli := comps["//networksecurity.googleapis.com/projects/p1/locations/global/clientTlsPolicies/cli-mtls"]
	if cbom.GetProperty(cli, "gcp:tls:mtls") != "true" || cbom.GetProperty(cli, "gcp:tls:sni") != "internal.svc.local" {
		t.Fatalf("unexpected ClientTlsPolicy properties: %+v", cli.Properties)
	}
}

func TestTLS13PostQuantumKeyExchangeAndCNSA2(t *testing.T) {
	assets := []source.RawAsset{
		{
			Name:      "//compute.googleapis.com/projects/p1/global/sslPolicies/pqc-enabled",
			AssetType: assetTypeSSLPolicy,
			Location:  "global",
			Data: map[string]any{
				"profile":                "RESTRICTED",
				"minTlsVersion":          "TLS_1_3",
				"postQuantumKeyExchange": "ENABLED",
			},
		},
		{
			Name:      "//compute.googleapis.com/projects/p1/global/sslPolicies/pqc-deferred",
			AssetType: assetTypeSSLPolicy,
			Location:  "global",
			Data: map[string]any{
				"profile":                "RESTRICTED",
				"minTlsVersion":          "TLS_1_3",
				"postQuantumKeyExchange": "DEFERRED",
			},
		},
	}

	b := cbom.NewBuilder()
	if err := NewTLSCollector().Collect(assets, b); err != nil {
		t.Fatalf("TLS Collect failed: %v", err)
	}
	bom := b.Build("projects/p1", "test")
	comps := indexComponents(bom)
	deps := indexDeps(bom)

	enabled := comps["//compute.googleapis.com/projects/p1/global/sslPolicies/pqc-enabled"]
	if cbom.GetProperty(enabled, cbom.PropQuantumStatus) != catalog.QuantumStatusSafe {
		t.Fatalf("expected TLS 1.3 + postQuantumKeyExchange=ENABLED to be quantum-safe, got %q", cbom.GetProperty(enabled, cbom.PropQuantumStatus))
	}
	if cbom.GetProperty(enabled, "gcp:tls:post-quantum-key-exchange") != "ENABLED" {
		t.Fatalf("expected post-quantum-key-exchange=ENABLED")
	}
	if cbom.GetProperty(enabled, cbom.PropCNSA2Status) != catalog.CNSA2StatusNonCompliant {
		t.Fatalf("expected X25519MLKEM768 policy to be CNSA 2.0 non-compliant, got %q", cbom.GetProperty(enabled, cbom.PropCNSA2Status))
	}
	if !hasDep(deps, enabled.BOMRef, "alg:x25519-mlkem768") {
		t.Fatalf("expected pqc-enabled SslPolicy -> alg:x25519-mlkem768 dependency")
	}

	deferred := comps["//compute.googleapis.com/projects/p1/global/sslPolicies/pqc-deferred"]
	if cbom.GetProperty(deferred, cbom.PropQuantumStatus) != catalog.QuantumStatusVulnerable {
		t.Fatalf("expected TLS 1.3 + postQuantumKeyExchange=DEFERRED to be quantum-vulnerable, got %q", cbom.GetProperty(deferred, cbom.PropQuantumStatus))
	}
	if cbom.GetProperty(deferred, "gcp:tls:post-quantum-key-exchange") != "DEFERRED" {
		t.Fatalf("expected post-quantum-key-exchange=DEFERRED")
	}
	if hasDep(deps, deferred.BOMRef, "alg:x25519-mlkem768") {
		t.Fatalf("did not expect deferred SslPolicy to link alg:x25519-mlkem768")
	}
}

func indexComponents(bom *cdx.BOM) map[string]cdx.Component {
	out := make(map[string]cdx.Component)
	if bom.Components != nil {
		for _, c := range *bom.Components {
			out[c.BOMRef] = c
		}
	}
	return out
}

func indexDeps(bom *cdx.BOM) map[string]map[string]bool {
	out := make(map[string]map[string]bool)
	if bom.Dependencies != nil {
		for _, d := range *bom.Dependencies {
			m := make(map[string]bool)
			if d.Dependencies != nil {
				for _, t := range *d.Dependencies {
					m[t] = true
				}
			}
			out[d.Ref] = m
		}
	}
	return out
}

func hasDep(deps map[string]map[string]bool, from, to string) bool {
	return deps[from][to]
}

func generateTestCertPEM(t *testing.T, expired bool, weakRSA1024 bool) string {
	t.Helper()
	now := time.Now().UTC()
	notBefore := now.Add(-24 * time.Hour)
	notAfter := now.Add(365 * 24 * time.Hour)
	if expired {
		notBefore = now.Add(-730 * 24 * time.Hour)
		notAfter = now.Add(-24 * time.Hour)
	}

	tmpl := x509.Certificate{
		SerialNumber: big.NewInt(1001),
		Subject:      pkix.Name{CommonName: "test.example.com", Organization: []string{"Test"}},
		NotBefore:    notBefore,
		NotAfter:     notAfter,
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		IsCA:         true,
	}

	var der []byte
	var err error
	if weakRSA1024 {
		priv, gErr := rsa.GenerateKey(rand.Reader, 1024)
		if gErr != nil {
			t.Fatalf("rsa keygen: %v", gErr)
		}
		der, err = x509.CreateCertificate(rand.Reader, &tmpl, &tmpl, &priv.PublicKey, priv)
	} else {
		priv, gErr := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if gErr != nil {
			t.Fatalf("ecdsa keygen: %v", gErr)
		}
		der, err = x509.CreateCertificate(rand.Reader, &tmpl, &tmpl, &priv.PublicKey, priv)
	}
	if err != nil {
		t.Fatalf("create cert: %v", err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}
