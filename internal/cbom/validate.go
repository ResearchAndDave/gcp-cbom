package cbom

import (
	"fmt"

	cdx "github.com/CycloneDX/cyclonedx-go"
)

// ValidateGraph enforces structural, referential-integrity, and canonical ordering
// invariants across an assembled or decoded CycloneDX CBOM.
func ValidateGraph(bom *cdx.BOM) error {
	if bom == nil {
		return fmt.Errorf("cannot validate nil BOM")
	}

	knownRefs := make(map[string]struct{})
	if bom.Metadata != nil && bom.Metadata.Component != nil && bom.Metadata.Component.BOMRef != "" {
		knownRefs[bom.Metadata.Component.BOMRef] = struct{}{}
	}

	compRefs := make(map[string]struct{})
	if bom.Components != nil {
		prevRef := ""
		sawUnnamed := false
		for i, c := range *bom.Components {
			if c.BOMRef == "" {
				sawUnnamed = true
			} else {
				if sawUnnamed {
					return fmt.Errorf("components[%d] (%q) has bom-ref after unnamed component", i, c.BOMRef)
				}
				if _, dup := compRefs[c.BOMRef]; dup {
					return fmt.Errorf("duplicate component bom-ref %q", c.BOMRef)
				}
				if prevRef != "" && c.BOMRef < prevRef {
					return fmt.Errorf("components are not canonically sorted: %q before %q", prevRef, c.BOMRef)
				}
				prevRef = c.BOMRef
				compRefs[c.BOMRef] = struct{}{}
				knownRefs[c.BOMRef] = struct{}{}
			}
			if err := validateSortedProperties(c.BOMRef, c.Properties); err != nil {
				return err
			}
		}

		for _, c := range *bom.Components {
			if err := validateCryptoRefs(c, knownRefs); err != nil {
				return err
			}
		}
	}

	if bom.Dependencies != nil {
		seenDepSources := make(map[string]struct{}, len(*bom.Dependencies))
		prevSource := ""
		for _, dep := range *bom.Dependencies {
			if dep.Ref == "" {
				return fmt.Errorf("dependency entry has empty ref")
			}
			if _, ok := knownRefs[dep.Ref]; !ok {
				return fmt.Errorf("dependency source ref %q does not resolve to any component", dep.Ref)
			}
			if _, dup := seenDepSources[dep.Ref]; dup {
				return fmt.Errorf("duplicate dependency entry for ref %q", dep.Ref)
			}
			if prevSource != "" && dep.Ref < prevSource {
				return fmt.Errorf("dependencies are not canonically sorted: %q before %q", prevSource, dep.Ref)
			}
			prevSource = dep.Ref
			seenDepSources[dep.Ref] = struct{}{}

			if dep.Dependencies == nil {
				continue
			}
			seenTargets := make(map[string]struct{}, len(*dep.Dependencies))
			prevTarget := ""
			for _, target := range *dep.Dependencies {
				if target == "" {
					return fmt.Errorf("dependency %q contains empty target ref", dep.Ref)
				}
				if _, ok := knownRefs[target]; !ok {
					return fmt.Errorf("dangling dependency edge %q -> %q", dep.Ref, target)
				}
				if _, dup := seenTargets[target]; dup {
					return fmt.Errorf("duplicate dependency target %q under %q", target, dep.Ref)
				}
				if prevTarget != "" && target < prevTarget {
					return fmt.Errorf("dependency targets under %q are not sorted: %q before %q", dep.Ref, prevTarget, target)
				}
				prevTarget = target
				seenTargets[target] = struct{}{}
			}
		}
	}

	return nil
}

func validateSortedProperties(owner string, ps *[]cdx.Property) error {
	if ps == nil || len(*ps) <= 1 {
		return nil
	}
	list := *ps
	for i := 1; i < len(list); i++ {
		a, b := list[i-1], list[i]
		if a.Name > b.Name || (a.Name == b.Name && a.Value > b.Value) {
			return fmt.Errorf("properties on %q are not canonically sorted: (%q,%q) before (%q,%q)",
				owner, a.Name, a.Value, b.Name, b.Value)
		}
	}
	return nil
}

func validateCryptoRefs(c cdx.Component, knownRefs map[string]struct{}) error {
	if c.CryptoProperties == nil {
		return nil
	}
	cp := c.CryptoProperties
	if cp.CertificateProperties != nil {
		if ref := string(cp.CertificateProperties.SignatureAlgorithmRef); ref != "" {
			if _, ok := knownRefs[ref]; !ok {
				return fmt.Errorf("component %q has dangling signatureAlgorithmRef %q", c.BOMRef, ref)
			}
		}
		if ref := string(cp.CertificateProperties.SubjectPublicKeyRef); ref != "" {
			if _, ok := knownRefs[ref]; !ok {
				return fmt.Errorf("component %q has dangling subjectPublicKeyRef %q", c.BOMRef, ref)
			}
		}
	}
	if cp.RelatedCryptoMaterialProperties != nil {
		if ref := string(cp.RelatedCryptoMaterialProperties.AlgorithmRef); ref != "" {
			if _, ok := knownRefs[ref]; !ok {
				return fmt.Errorf("component %q has dangling algorithmRef %q", c.BOMRef, ref)
			}
		}
	}
	if cp.ProtocolProperties != nil && cp.ProtocolProperties.CipherSuites != nil {
		for _, cs := range *cp.ProtocolProperties.CipherSuites {
			if cs.Algorithms == nil {
				continue
			}
			for _, algRef := range *cs.Algorithms {
				ref := string(algRef)
				if ref == "" {
					continue
				}
				if _, ok := knownRefs[ref]; !ok {
					return fmt.Errorf("component %q cipherSuite %q has dangling algorithm ref %q", c.BOMRef, cs.Name, ref)
				}
			}
		}
	}
	return nil
}
