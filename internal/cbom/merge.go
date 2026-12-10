package cbom

import (
	cdx "github.com/CycloneDX/cyclonedx-go"
)

// Merge combines multiple CycloneDX BOMs (for example, a GCP control-plane CBOM and one or more
// workload CBOMs from cbomkit-theia or cryptoscan) into a single deduplicated CycloneDX 1.6 CBOM.
func Merge(boms []*cdx.BOM, scopeName, toolVersion string) *cdx.BOM {
	b := NewBuilder()
	if scopeName == "" {
		scopeName = "merged-cbom"
	}

	for _, src := range boms {
		if src == nil {
			continue
		}
		if src.Components != nil {
			for _, comp := range *src.Components {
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

	return b.Build(scopeName, toolVersion)
}
