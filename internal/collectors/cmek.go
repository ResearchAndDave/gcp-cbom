package collectors

import (
	"strings"

	cdx "github.com/CycloneDX/cyclonedx-go"
	"github.com/ResearchAndDave/cbom-generator/internal/cbom"
	"github.com/ResearchAndDave/cbom-generator/internal/source"
)

const (
	assetTypeGCSBucket        = "storage.googleapis.com/Bucket"
	assetTypeBQDataset        = "bigquery.googleapis.com/Dataset"
	assetTypeSQLInstance      = "sqladmin.googleapis.com/Instance"
	assetTypeComputeDisk      = "compute.googleapis.com/Disk"
	assetTypeGKECluster       = "container.googleapis.com/Cluster"
	assetTypeSecret           = "secretmanager.googleapis.com/Secret"
	assetTypeArtifactRepo     = "artifactregistry.googleapis.com/Repository"
	assetTypeLoggingLogBucket = "logging.googleapis.com/LogBucket"
	assetTypePubSubTopic      = "pubsub.googleapis.com/Topic"
	assetTypeSpannerDB        = "spanner.googleapis.com/Database"
	assetTypeCloudRunService  = "run.googleapis.com/Service"
)

type cmekSpec struct {
	assetType     string
	componentType cdx.ComponentType
	extract       func(data map[string]any) []string
	trim          func(kmsKeys []string) map[string]any
}

var cmekSpecs = []cmekSpec{
	{
		assetType:     assetTypeGCSBucket,
		componentType: cdx.ComponentTypeData,
		extract:       singleKeyExtractor("encryption", "defaultKmsKeyName"),
		trim:          singleKeyTrimmer("encryption", "defaultKmsKeyName"),
	},
	{
		assetType:     assetTypeBQDataset,
		componentType: cdx.ComponentTypeData,
		extract:       singleKeyExtractor("defaultEncryptionConfiguration", "kmsKeyName"),
		trim:          singleKeyTrimmer("defaultEncryptionConfiguration", "kmsKeyName"),
	},
	{
		assetType:     assetTypeSQLInstance,
		componentType: cdx.ComponentTypeData,
		extract:       singleKeyExtractor("diskEncryptionConfiguration", "kmsKeyName"),
		trim:          singleKeyTrimmer("diskEncryptionConfiguration", "kmsKeyName"),
	},
	{
		assetType:     assetTypeComputeDisk,
		componentType: cdx.ComponentTypeData,
		extract:       singleKeyExtractor("diskEncryptionKey", "kmsKeyName"),
		trim:          singleKeyTrimmer("diskEncryptionKey", "kmsKeyName"),
	},
	{
		assetType:     assetTypeGKECluster,
		componentType: cdx.ComponentTypeData,
		extract: func(d map[string]any) []string {
			state := strings.ToUpper(source.GetString(d, "databaseEncryption", "state"))
			keyName := source.GetString(d, "databaseEncryption", "keyName")
			if state == "DECRYPTED" || keyName == "" {
				return nil
			}
			return []string{keyName}
		},
		trim: func(keys []string) map[string]any {
			return map[string]any{"databaseEncryption": map[string]any{"state": "ENCRYPTED", "keyName": keys[0]}}
		},
	},
	{
		assetType:     assetTypeSecret,
		componentType: cdx.ComponentTypeData,
		extract: func(d map[string]any) []string {
			var keys []string
			if k := source.GetString(d, "replication", "automatic", "customerManagedEncryption", "kmsKeyName"); k != "" {
				keys = append(keys, k)
			}
			for _, rep := range source.GetMapSlice(d, "replication", "userManaged", "replicas") {
				if k := source.GetString(rep, "customerManagedEncryption", "kmsKeyName"); k != "" {
					keys = append(keys, k)
				}
			}
			return dedupeNonEmpty(keys)
		},
		trim: func(keys []string) map[string]any {
			if len(keys) == 1 {
				return map[string]any{
					"replication": map[string]any{
						"automatic": map[string]any{
							"customerManagedEncryption": map[string]any{"kmsKeyName": keys[0]},
						},
					},
				}
			}
			replicas := make([]any, 0, len(keys))
			for _, k := range keys {
				replicas = append(replicas, map[string]any{
					"customerManagedEncryption": map[string]any{"kmsKeyName": k},
				})
			}
			return map[string]any{
				"replication": map[string]any{
					"userManaged": map[string]any{"replicas": replicas},
				},
			}
		},
	},
	{
		assetType:     assetTypeArtifactRepo,
		componentType: cdx.ComponentTypeData,
		extract: func(d map[string]any) []string {
			if k := source.GetString(d, "kmsKeyName"); k != "" {
				return []string{k}
			}
			if k := source.GetString(d, "encryptionConfig", "kmsKeyName"); k != "" {
				return []string{k}
			}
			return nil
		},
		trim: singleKeyTrimmer("kmsKeyName"),
	},
	{
		assetType:     assetTypeLoggingLogBucket,
		componentType: cdx.ComponentTypeData,
		extract:       singleKeyExtractor("cmekSettings", "kmsKeyName"),
		trim:          singleKeyTrimmer("cmekSettings", "kmsKeyName"),
	},
	{
		assetType:     assetTypePubSubTopic,
		componentType: cdx.ComponentTypeData,
		extract:       singleKeyExtractor("kmsKeyName"),
		trim:          singleKeyTrimmer("kmsKeyName"),
	},
	{
		assetType:     assetTypeSpannerDB,
		componentType: cdx.ComponentTypeData,
		extract: func(d map[string]any) []string {
			var keys []string
			if k := source.GetString(d, "encryptionConfig", "kmsKeyName"); k != "" {
				keys = append(keys, k)
			}
			keys = append(keys, source.GetStringSlice(d, "encryptionConfig", "kmsKeyNames")...)
			return dedupeNonEmpty(keys)
		},
		trim: func(keys []string) map[string]any {
			if len(keys) == 1 {
				return map[string]any{"encryptionConfig": map[string]any{"kmsKeyName": keys[0]}}
			}
			return map[string]any{"encryptionConfig": map[string]any{"kmsKeyNames": append([]string(nil), keys...)}}
		},
	},
	{
		assetType:     assetTypeCloudRunService,
		componentType: cdx.ComponentTypeApplication,
		extract: func(d map[string]any) []string {
			if k := source.GetString(d, "template", "encryptionKey"); k != "" {
				return []string{k}
			}
			if k := source.GetString(d, "spec", "template", "metadata", "annotations", "run.googleapis.com/encryption-key"); k != "" {
				return []string{k}
			}
			return nil
		},
		trim: singleKeyTrimmer("template", "encryptionKey"),
	},
}

func singleKeyExtractor(keys ...string) func(map[string]any) []string {
	return func(d map[string]any) []string {
		if k := source.GetString(d, keys...); k != "" {
			return []string{k}
		}
		return nil
	}
}

func singleKeyTrimmer(keys ...string) func([]string) map[string]any {
	return func(kmsKeys []string) map[string]any {
		root := make(map[string]any)
		cur := root
		for i := 0; i < len(keys)-1; i++ {
			next := make(map[string]any)
			cur[keys[i]] = next
			cur = next
		}
		cur[keys[len(keys)-1]] = kmsKeys[0]
		return root
	}
}

func dedupeNonEmpty(in []string) []string {
	if len(in) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, len(in))
	out := make([]string, 0, len(in))
	for _, s := range in {
		s = strings.TrimSpace(s)
		if s == "" {
			continue
		}
		if _, ok := seen[s]; ok {
			continue
		}
		seen[s] = struct{}{}
		out = append(out, s)
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

var cmekSpecByType = func() map[string]cmekSpec {
	m := make(map[string]cmekSpec, len(cmekSpecs))
	for _, s := range cmekSpecs {
		m[s.assetType] = s
	}
	return m
}()

func isCMEKAssetType(assetType string) bool {
	_, ok := cmekSpecByType[assetType]
	return ok
}

// ExtractCMEKKeys extracts all Cloud KMS key references from a supported resource payload.
func ExtractCMEKKeys(assetType string, data map[string]any) []string {
	spec, ok := cmekSpecByType[assetType]
	if !ok {
		return nil
	}
	return dedupeNonEmpty(spec.extract(data))
}

// ExtractCMEKKey extracts the primary Cloud KMS key reference from a supported resource payload.
func ExtractCMEKKey(assetType string, data map[string]any) string {
	keys := ExtractCMEKKeys(assetType, data)
	if len(keys) == 0 {
		return ""
	}
	return keys[0]
}

// TrimCMEKData returns a minimal map containing only the CMEK key field(s) for the given asset type.
func TrimCMEKData(assetType string, kmsKeys []string) map[string]any {
	spec, ok := cmekSpecByType[assetType]
	clean := dedupeNonEmpty(kmsKeys)
	if !ok || len(clean) == 0 {
		return nil
	}
	return spec.trim(clean)
}

// CMEKCollector discovers customer-managed encryption key (CMEK) bindings across GCP
// data-at-rest and serverless services and links them to their Cloud KMS keys in CycloneDX dependencies.
type CMEKCollector struct{}

func NewCMEKCollector() *CMEKCollector { return &CMEKCollector{} }

func (c *CMEKCollector) Name() string { return "cmek" }

func (c *CMEKCollector) AssetTypes() []string {
	out := make([]string, 0, len(cmekSpecs))
	for _, s := range cmekSpecs {
		out = append(out, s.assetType)
	}
	return out
}

func (c *CMEKCollector) Collect(assets []source.RawAsset, b *cbom.Builder) error {
	for _, a := range assets {
		spec, ok := cmekSpecByType[a.AssetType]
		if !ok {
			continue
		}
		rawKeys := dedupeNonEmpty(spec.extract(a.Data))
		if len(rawKeys) == 0 {
			continue
		}

		normKeys := make([]string, 0, len(rawKeys))
		for _, rawKMS := range rawKeys {
			kmsRef := source.NormalizeKMSRef(rawKMS)
			targetType := assetTypeKMSCryptoKey
			if source.KMSKeyFromVersionRef(kmsRef) != "" {
				targetType = assetTypeKMSCryptoKeyVersion
			}
			b.EnsureStubComponent(kmsRef, source.ShortResourceName(kmsRef), cdx.ComponentTypeCryptographicAsset, []cdx.Property{
				{Name: cbom.PropAssetType, Value: targetType},
			})
			normKeys = append(normKeys, kmsRef)
		}

		props := []cdx.Property{
			{Name: cbom.PropAssetType, Value: a.AssetType},
			{Name: "gcp:cmek:enabled", Value: "true"},
			{Name: "gcp:cmek:kms-key-ref", Value: strings.Join(normKeys, ",")},
		}
		if a.Location != "" {
			props = append(props, cdx.Property{Name: "gcp:location", Value: a.Location})
		}
		props = append(props, HierarchyProps(a)...)

		compType := spec.componentType
		if compType == "" {
			compType = cdx.ComponentTypeData
		}

		b.UpsertComponent(cdx.Component{
			BOMRef:     a.Name,
			Type:       compType,
			Name:       source.ShortResourceName(a.Name),
			Properties: &props,
		})
		for _, kmsRef := range normKeys {
			b.AddDependency(a.Name, kmsRef)
		}
	}
	return nil
}
