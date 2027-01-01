package cbom

import (
	"fmt"
	"math"
	"strings"
	"time"

	cdx "github.com/CycloneDX/cyclonedx-go"
	"github.com/ResearchAndDave/gcp-cbom/internal/catalog"
)

// Merge combines multiple CycloneDX BOMs (for example, a GCP control-plane CBOM and one or more
// workload CBOMs from cbomkit-theia, cdxgen, or cryptoscan) into a single deduplicated CycloneDX 1.6 CBOM,
// automatically enriching external cryptographic assets with NIST PQC and NSA CNSA 2.0 readiness metadata.
func Merge(boms []*cdx.BOM, scopeName, toolVersion string) *cdx.BOM {
	b := NewBuilder()
	if scopeName == "" {
		scopeName = "merged-cbom"
	}

	for _, src := range boms {
		if src == nil {
			continue
		}
		srcName := ""
		if src.Metadata != nil && src.Metadata.Component != nil {
			srcName = strings.TrimSpace(src.Metadata.Component.Name)
		}
		if src.Components != nil {
			for _, comp := range *src.Components {
				if srcName != "" && GetProperty(comp, "gcp:project") == "" && GetProperty(comp, PropSource) == "" {
					if comp.CryptoProperties == nil || comp.CryptoProperties.AssetType != cdx.CryptoAssetTypeAlgorithm {
						SetProperty(&comp, PropSource, srcName)
					}
				}
				b.UpsertComponent(comp)
			}
		}
		if src.Dependencies != nil {
			for _, dep := range *src.Dependencies {
				if dep.Dependencies == nil {
					continue
				}
				for _, target := range *dep.Dependencies {
					b.AddDependency(dep.Ref, target)
				}
			}
		}
	}

	b.enrichMergedCrypto()
	return b.Build(scopeName, toolVersion)
}

func (b *Builder) enrichMergedCrypto() {
	// Pass 1: Classify algorithms and protocols lacking PQC / CNSA 2.0 metadata.
	for ref, comp := range b.components {
		if comp.CryptoProperties == nil {
			continue
		}
		switch comp.CryptoProperties.AssetType {
		case cdx.CryptoAssetTypeAlgorithm, cdx.CryptoAssetTypeProtocol:
			q, cnsa := catalog.ClassifyCryptoComponent(comp)
			stampMissingStatus(&comp, q, cnsa)
			b.components[ref] = comp
		}
	}

	// Pass 2: Propagate status onto related-crypto-material (keys/secrets) from linked algorithms.
	for ref, comp := range b.components {
		if comp.CryptoProperties == nil || comp.CryptoProperties.AssetType != cdx.CryptoAssetTypeRelatedCryptoMaterial {
			continue
		}
		var refs []string
		if mat := comp.CryptoProperties.RelatedCryptoMaterialProperties; mat != nil && mat.AlgorithmRef != "" {
			refs = append(refs, string(mat.AlgorithmRef))
		}
		for target := range b.deps[ref] {
			refs = append(refs, target)
		}
		q, cnsa := b.worstReferencedStatus(refs)
		stampMissingStatus(&comp, q, cnsa)
		b.components[ref] = comp
	}

	// Pass 3: Propagate status and expiry checks onto X.509 certificates.
	now := b.nowFunc().UTC()
	for ref, comp := range b.components {
		if comp.CryptoProperties == nil || comp.CryptoProperties.AssetType != cdx.CryptoAssetTypeCertificate {
			continue
		}
		var refs []string
		if cp := comp.CryptoProperties.CertificateProperties; cp != nil {
			if cp.SignatureAlgorithmRef != "" {
				refs = append(refs, string(cp.SignatureAlgorithmRef))
			}
			if cp.SubjectPublicKeyRef != "" {
				refs = append(refs, string(cp.SubjectPublicKeyRef))
			}
			if cp.NotValidAfter != "" && GetProperty(comp, "gcp:cert:expired") == "" {
				if exp, err := parseTimestamp(cp.NotValidAfter); err == nil {
					daysLeft := int(math.Floor(exp.UTC().Sub(now).Hours() / 24))
					SetProperty(&comp, "gcp:cert:expired", fmt.Sprintf("%t", now.After(exp.UTC())))
					SetProperty(&comp, "gcp:cert:days-until-expiry", fmt.Sprintf("%d", daysLeft))
				}
			}
		}
		for target := range b.deps[ref] {
			refs = append(refs, target)
		}
		q, cnsa := b.worstReferencedStatus(refs)
		stampMissingStatus(&comp, q, cnsa)
		b.components[ref] = comp
	}
}

func (b *Builder) worstReferencedStatus(refs []string) (string, string) {
	qWorst, cnsaWorst := "", ""
	for _, target := range refs {
		tc, ok := b.components[target]
		if !ok {
			continue
		}
		if q := GetProperty(tc, PropQuantumStatus); q != "" {
			qWorst = catalog.WorstQuantumStatus(qWorst, q)
		}
		if cnsa := GetProperty(tc, PropCNSA2Status); cnsa != "" {
			cnsaWorst = catalog.WorstCNSA2Status(cnsaWorst, cnsa)
		}
	}
	return qWorst, cnsaWorst
}

func stampMissingStatus(comp *cdx.Component, q, cnsa string) {
	if existingQ := GetProperty(*comp, PropQuantumStatus); (existingQ == "" || existingQ == catalog.QuantumStatusUnknown) && q != "" && q != catalog.QuantumStatusUnknown {
		SetProperty(comp, PropQuantumStatus, q)
	}
	if existingC := GetProperty(*comp, PropCNSA2Status); (existingC == "" || existingC == catalog.CNSA2StatusUnknown) && cnsa != "" && cnsa != catalog.CNSA2StatusUnknown {
		SetProperty(comp, PropCNSA2Status, cnsa)
	}
}

func parseTimestamp(raw string) (time.Time, error) {
	if t, err := time.Parse(time.RFC3339, raw); err == nil {
		return t, nil
	}
	return time.Parse(time.RFC3339Nano, raw)
}
