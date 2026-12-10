package collectors

import (
	"fmt"
	"sort"
	"strings"

	cdx "github.com/CycloneDX/cyclonedx-go"
	"github.com/ResearchAndDave/cbom-generator/internal/cbom"
	"github.com/ResearchAndDave/cbom-generator/internal/source"
)

const AssetTypeProject = "cloudresourcemanager.googleapis.com/Project"

// Collector inspects a slice of Cloud Asset Inventory resources and writes
// normalized CycloneDX components and dependency edges into a CBOM Builder.
type Collector interface {
	Name() string
	AssetTypes() []string
	Collect(assets []source.RawAsset, b *cbom.Builder) error
}

// DefaultCollectors returns all built-in GCP control-plane CBOM collectors.
func DefaultCollectors() []Collector {
	return []Collector{
		NewKMSCollector(),
		NewPKICollector(),
		NewTLSCollector(),
		NewSQLCollector(),
		NewVPNCollector(),
		NewCMEKCollector(),
	}
}

// SelectCollectors returns the subset of built-in collectors matching names.
// If names is empty, all DefaultCollectors are returned.
func SelectCollectors(names []string) ([]Collector, error) {
	all := DefaultCollectors()
	if len(names) == 0 {
		return all, nil
	}

	byName := make(map[string]Collector, len(all))
	for _, c := range all {
		byName[c.Name()] = c
	}

	var selected []Collector
	seen := make(map[string]struct{}, len(names))
	for _, raw := range names {
		name := strings.ToLower(strings.TrimSpace(raw))
		if name == "" {
			continue
		}
		if _, dup := seen[name]; dup {
			continue
		}
		c, ok := byName[name]
		if !ok {
			return nil, fmt.Errorf("unknown collector %q (valid: kms, pki, tls, sql, vpn, cmek)", name)
		}
		seen[name] = struct{}{}
		selected = append(selected, c)
	}
	if len(selected) == 0 {
		return all, nil
	}
	return selected, nil
}

// RequiredAssetTypes returns the sorted, deduplicated union of CAI asset types
// needed by the provided collectors (including Project metadata for number->ID resolution).
func RequiredAssetTypes(collectors []Collector) []string {
	set := map[string]struct{}{
		AssetTypeProject: {},
	}
	for _, c := range collectors {
		for _, t := range c.AssetTypes() {
			set[t] = struct{}{}
		}
	}
	out := make([]string, 0, len(set))
	for t := range set {
		out = append(out, t)
	}
	sort.Strings(out)
	return out
}

// HierarchyProps builds CycloneDX properties capturing the GCP project, folders,
// organization, and full ancestor path of a RawAsset.
func HierarchyProps(a source.RawAsset) []cdx.Property {
	var props []cdx.Property
	if proj := source.ExtractProject(a); proj != "" {
		props = append(props, cdx.Property{Name: "gcp:project", Value: proj})
	}
	if org := source.ExtractOrganization(a); org != "" {
		props = append(props, cdx.Property{Name: "gcp:organization", Value: org})
	}
	if folders := source.ExtractFolders(a); len(folders) > 0 {
		props = append(props, cdx.Property{Name: "gcp:folders", Value: strings.Join(folders, ",")})
	}
	if len(a.Ancestors) > 0 {
		props = append(props, cdx.Property{Name: "gcp:ancestors", Value: strings.Join(a.Ancestors, ",")})
	}
	return props
}

// FilterAndTrim returns a streaming source.FilterFunc that drops non-CMEK
// data-at-rest resources during ingestion (unless handled by sql) and trims kept
// payloads down to only the cryptographic fields needed by collectors.
func FilterAndTrim(selected []Collector) source.FilterFunc {
	cmekEnabled := len(selected) == 0
	sqlEnabled := len(selected) == 0
	for _, c := range selected {
		switch c.Name() {
		case "cmek":
			cmekEnabled = true
		case "sql":
			sqlEnabled = true
		}
	}

	return func(a source.RawAsset) (source.RawAsset, bool) {
		if a.AssetType == AssetTypeProject {
			trimmed := make(map[string]any, 2)
			if pid := source.GetString(a.Data, "projectId"); pid != "" {
				trimmed["projectId"] = pid
			}
			if pnum := source.GetString(a.Data, "projectNumber"); pnum != "" {
				trimmed["projectNumber"] = pnum
			}
			a.Data = trimmed
			return a, true
		}
		if a.AssetType == assetTypeSQLInstance {
			if sqlEnabled {
				a.Data = trimSQLData(a.Data)
				return a, true
			}
			if !cmekEnabled {
				return source.RawAsset{}, false
			}
		}
		if !isCMEKAssetType(a.AssetType) {
			return a, true
		}
		if !cmekEnabled {
			return source.RawAsset{}, false
		}
		kmsKeys := ExtractCMEKKeys(a.AssetType, a.Data)
		if len(kmsKeys) == 0 {
			return source.RawAsset{}, false
		}
		a.Data = TrimCMEKData(a.AssetType, kmsKeys)
		return a, true
	}
}
