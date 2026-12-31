package collectors

import (
	"strconv"
	"strings"

	cdx "github.com/CycloneDX/cyclonedx-go"
	"github.com/ResearchAndDave/gcp-cbom/internal/catalog"
	"github.com/ResearchAndDave/gcp-cbom/internal/cbom"
	"github.com/ResearchAndDave/gcp-cbom/internal/source"
)

const (
	assetTypeKMSCryptoKey        = "cloudkms.googleapis.com/CryptoKey"
	assetTypeKMSCryptoKeyVersion = "cloudkms.googleapis.com/CryptoKeyVersion"
)

// KMSCollector inventories Cloud KMS CryptoKeys and CryptoKeyVersions.
type KMSCollector struct{}

func NewKMSCollector() *KMSCollector { return &KMSCollector{} }

func (c *KMSCollector) Name() string { return "kms" }

func (c *KMSCollector) AssetTypes() []string {
	return []string{assetTypeKMSCryptoKey, assetTypeKMSCryptoKeyVersion}
}

func (c *KMSCollector) Collect(assets []source.RawAsset, b *cbom.Builder) error {
	keysWithVersions := make(map[string]bool)
	keyTemplates := make(map[string]string)
	keyActiveWorstStatus := make(map[string]string)
	keyActiveWorstCNSA2 := make(map[string]string)

	for _, a := range assets {
		if a.AssetType == assetTypeKMSCryptoKey && a.Name != "" {
			if tmplAlg := source.GetString(a.Data, "versionTemplate", "algorithm"); tmplAlg != "" {
				keyTemplates[source.NormalizeKMSRef(a.Name)] = tmplAlg
			}
		}
	}

	for _, a := range assets {
		if a.AssetType != assetTypeKMSCryptoKeyVersion {
			continue
		}
		verRef := source.NormalizeKMSRef(a.Name)
		parentKey := source.KMSKeyFromVersionRef(verRef)
		if parentKey == "" {
			continue
		}
		keysWithVersions[parentKey] = true
		if strings.EqualFold(source.GetString(a.Data, "state"), "DESTROYED") {
			continue
		}
		alg := source.GetString(a.Data, "algorithm")
		if alg == "" {
			alg = keyTemplates[parentKey]
		}
		if alg != "" {
			spec := catalog.LookupKMSAlgorithm(alg)
			keyActiveWorstStatus[parentKey] = catalog.WorstQuantumStatus(keyActiveWorstStatus[parentKey], spec.QuantumStatus)
			keyActiveWorstCNSA2[parentKey] = catalog.WorstCNSA2Status(keyActiveWorstCNSA2[parentKey], spec.CNSA2Status)
		}
	}

	// First pass: register CryptoKey containers.
	for _, a := range assets {
		if a.AssetType != assetTypeKMSCryptoKey {
			continue
		}
		keyRef := source.NormalizeKMSRef(a.Name)
		purpose := source.GetString(a.Data, "purpose")
		rotPeriod := source.GetString(a.Data, "rotationPeriod")
		tmplAlg := source.GetString(a.Data, "versionTemplate", "algorithm")
		tmplProt := source.GetString(a.Data, "versionTemplate", "protectionLevel")
		if tmplAlg != "" {
			keyTemplates[keyRef] = tmplAlg
		}

		props := []cdx.Property{
			{Name: cbom.PropAssetType, Value: assetTypeKMSCryptoKey},
		}
		if a.Location != "" {
			props = append(props, cdx.Property{Name: "gcp:location", Value: a.Location})
		}
		if purpose != "" {
			props = append(props, cdx.Property{Name: "gcp:kms:purpose", Value: purpose})
		}
		if rotPeriod != "" {
			props = append(props, cdx.Property{Name: "gcp:kms:rotation-period", Value: rotPeriod})
		}
		if tmplProt != "" {
			props = append(props, cdx.Property{Name: "gcp:kms:protection-level", Value: tmplProt})
		}
		if tmplAlg != "" {
			props = append(props, cdx.Property{Name: "gcp:kms:template-algorithm", Value: tmplAlg})
		}
		props = append(props, HierarchyProps(a)...)

		matType := kmsMaterialType(tmplAlg, purpose)
		var algRef string
		keyStatus := keyActiveWorstStatus[keyRef]
		keyCNSA2 := keyActiveWorstCNSA2[keyRef]
		if tmplAlg != "" {
			spec := catalog.LookupKMSAlgorithm(tmplAlg)
			if keyStatus == "" {
				keyStatus = spec.QuantumStatus
			}
			if keyCNSA2 == "" {
				keyCNSA2 = spec.CNSA2Status
			}
			if !keysWithVersions[keyRef] {
				algRef = b.EnsureAlgorithm(spec)
			}
		}
		if keyStatus != "" {
			props = append(props, cdx.Property{Name: cbom.PropQuantumStatus, Value: keyStatus})
		}
		if keyCNSA2 != "" {
			props = append(props, cdx.Property{Name: cbom.PropCNSA2Status, Value: keyCNSA2})
		}

		comp := cdx.Component{
			BOMRef: keyRef,
			Type:   cdx.ComponentTypeCryptographicAsset,
			Name:   source.ShortResourceName(keyRef),
			CryptoProperties: &cdx.CryptoProperties{
				AssetType: cdx.CryptoAssetTypeRelatedCryptoMaterial,
				RelatedCryptoMaterialProperties: &cdx.RelatedCryptoMaterialProperties{
					Type:         matType,
					ID:           source.ShortResourceName(keyRef),
					AlgorithmRef: cdx.BOMReference(algRef),
				},
			},
			Properties: &props,
		}
		b.UpsertComponent(comp)
		if algRef != "" {
			b.AddDependency(keyRef, algRef)
		}
	}

	// Second pass: register CryptoKeyVersions and wire key -> version -> algorithm.
	for _, a := range assets {
		if a.AssetType != assetTypeKMSCryptoKeyVersion {
			continue
		}
		verRef := source.NormalizeKMSRef(a.Name)
		parentKey := source.KMSKeyFromVersionRef(verRef)
		stateRaw := source.GetString(a.Data, "state")
		alg := source.GetString(a.Data, "algorithm")
		if alg == "" {
			alg = keyTemplates[parentKey]
		}
		protLevel := source.GetString(a.Data, "protectionLevel")
		createTime := source.GetString(a.Data, "createTime")

		spec := catalog.LookupKMSAlgorithm(alg)
		algRef := b.EnsureAlgorithm(spec)

		props := []cdx.Property{
			{Name: cbom.PropAssetType, Value: assetTypeKMSCryptoKeyVersion},
			{Name: cbom.PropQuantumStatus, Value: spec.QuantumStatus},
			{Name: cbom.PropCNSA2Status, Value: spec.CNSA2Status},
		}
		if a.Location != "" {
			props = append(props, cdx.Property{Name: "gcp:location", Value: a.Location})
		}
		if stateRaw != "" {
			props = append(props, cdx.Property{Name: "gcp:kms:state", Value: stateRaw})
		}
		if protLevel != "" {
			props = append(props, cdx.Property{Name: "gcp:kms:protection-level", Value: protLevel})
		}
		if alg != "" {
			props = append(props, cdx.Property{Name: "gcp:kms:algorithm", Value: alg})
		}
		props = append(props, HierarchyProps(a)...)

		matProps := &cdx.RelatedCryptoMaterialProperties{
			Type:         kmsMaterialType(alg, ""),
			ID:           shortKMSVersionName(verRef),
			State:        mapKMSState(stateRaw),
			AlgorithmRef: cdx.BOMReference(algRef),
			CreationDate: createTime,
		}
		if bits := parseKeyBitSize(spec.ParameterSetIdentifier); bits > 0 {
			matProps.Size = &bits
		}

		comp := cdx.Component{
			BOMRef: verRef,
			Type:   cdx.ComponentTypeCryptographicAsset,
			Name:   shortKMSVersionName(verRef),
			CryptoProperties: &cdx.CryptoProperties{
				AssetType:                       cdx.CryptoAssetTypeRelatedCryptoMaterial,
				RelatedCryptoMaterialProperties: matProps,
			},
			Properties: &props,
		}
		b.UpsertComponent(comp)
		b.AddDependency(verRef, algRef)
		if parentKey != "" {
			b.EnsureStubComponent(parentKey, source.ShortResourceName(parentKey), cdx.ComponentTypeCryptographicAsset, []cdx.Property{
				{Name: cbom.PropAssetType, Value: assetTypeKMSCryptoKey},
			})
			b.AddDependency(parentKey, verRef)
		}
	}

	return nil
}

func kmsMaterialType(alg, purpose string) cdx.RelatedCryptoMaterialType {
	upperAlg := strings.ToUpper(alg)
	upperPurpose := strings.ToUpper(purpose)
	switch {
	case strings.Contains(upperAlg, "SYMMETRIC"),
		strings.HasPrefix(upperAlg, "AES_"),
		strings.HasPrefix(upperAlg, "HMAC_"),
		upperPurpose == "ENCRYPT_DECRYPT",
		upperPurpose == "MAC":
		return cdx.RelatedCryptoMaterialTypeSecretKey
	case upperAlg == "" && upperPurpose == "":
		return cdx.RelatedCryptoMaterialTypeKey
	default:
		return cdx.RelatedCryptoMaterialTypePrivateKey
	}
}

func mapKMSState(state string) cdx.CryptoKeyState {
	switch strings.ToUpper(strings.TrimSpace(state)) {
	case "ENABLED":
		return cdx.CryptoKeyStateActive
	case "DISABLED":
		return cdx.CryptoKeyStateSuspended
	case "DESTROYED":
		return cdx.CryptoKeyStateDestroyed
	case "DESTROY_SCHEDULED":
		return cdx.CryptoKeyStateDeactivated
	case "PENDING_GENERATION", "PENDING_IMPORT":
		return cdx.CryptoKeyStatePreActivation
	case "IMPORT_FAILED":
		return cdx.CryptoKeyStateCompromised
	default:
		return ""
	}
}

func parseKeyBitSize(param string) int {
	n, err := strconv.Atoi(param)
	if err != nil || n <= 0 {
		return 0
	}
	return n
}

func shortKMSVersionName(verRef string) string {
	parts := strings.Split(strings.Trim(verRef, "/"), "/")
	if len(parts) >= 3 && parts[len(parts)-2] == "cryptoKeyVersions" {
		return parts[len(parts)-3] + "/v" + parts[len(parts)-1]
	}
	return source.ShortResourceName(verRef)
}
