package source

import (
	"context"
	"encoding/json"
	"strings"
)

// RawAsset is a normalized Cloud Asset Inventory resource record decoupled from
// whether it came from the live CAI API, GCS, or an offline NDJSON export.
type RawAsset struct {
	Name      string
	AssetType string
	Ancestors []string
	Location  string
	Parent    string
	Data      map[string]any
}

// FilterFunc allows streaming callers to drop or trim RawAssets before buffering them in memory.
type FilterFunc func(RawAsset) (RawAsset, bool)

// FetchOptions configures asset-type filtering and optional streaming record filtering.
type FetchOptions struct {
	AssetTypes []string
	Filter     FilterFunc
}

// FetchStats captures ingestion counts for diagnostics and summary reporting.
type FetchStats struct {
	Scanned  int
	Kept     int
	Filtered int
	Files    int
}

// AssetSource fetches RawAssets matching opts.
type AssetSource interface {
	Fetch(ctx context.Context, opts FetchOptions) ([]RawAsset, FetchStats, error)
}

// ParseGCSURI parses a gs://bucket/prefix URI into bucket and object/prefix.
func ParseGCSURI(uri string) (bucket, objectOrPrefix string, ok bool) {
	trimmed := strings.TrimSpace(uri)
	if !strings.HasPrefix(trimmed, "gs://") {
		return "", "", false
	}
	rest := strings.TrimPrefix(trimmed, "gs://")
	if rest == "" {
		return "", "", false
	}
	idx := strings.IndexByte(rest, '/')
	if idx < 0 {
		if strings.ContainsAny(rest, " \t\n\r") {
			return "", "", false
		}
		return rest, "", true
	}
	bucket = rest[:idx]
	objectOrPrefix = rest[idx+1:]
	if bucket == "" || strings.ContainsAny(bucket, " \t\n\r") {
		return "", "", false
	}
	return bucket, objectOrPrefix, true
}

// ExtractProject extracts the GCP project ID or project number associated with a RawAsset.
func ExtractProject(a RawAsset) string {
	if id := extractSegmentAfter(a.Name, "projects"); id != "" {
		return id
	}
	if id := extractSegmentAfter(a.Parent, "projects"); id != "" {
		return id
	}
	for _, anc := range a.Ancestors {
		if strings.HasPrefix(anc, "projects/") {
			return strings.TrimPrefix(anc, "projects/")
		}
	}
	return ""
}

// ExtractOrganization extracts the GCP organization ID from Ancestors or Parent.
func ExtractOrganization(a RawAsset) string {
	for _, anc := range a.Ancestors {
		if strings.HasPrefix(anc, "organizations/") {
			return strings.TrimPrefix(anc, "organizations/")
		}
	}
	return extractSegmentAfter(a.Parent, "organizations")
}

// ExtractFolders extracts all GCP folder IDs from Ancestors in closest-to-root order.
func ExtractFolders(a RawAsset) []string {
	var folders []string
	for _, anc := range a.Ancestors {
		if strings.HasPrefix(anc, "folders/") {
			id := strings.TrimPrefix(anc, "folders/")
			if id != "" {
				folders = append(folders, id)
			}
		}
	}
	return folders
}

// ExtractProjectNumber returns the numeric GCP project number found in Ancestors, Parent, or Name.
func ExtractProjectNumber(a RawAsset) string {
	for _, anc := range a.Ancestors {
		if strings.HasPrefix(anc, "projects/") {
			if id := strings.TrimPrefix(anc, "projects/"); isAllDigits(id) {
				return id
			}
		}
	}
	if id := extractSegmentAfter(a.Parent, "projects"); isAllDigits(id) {
		return id
	}
	if id := extractSegmentAfter(a.Name, "projects"); isAllDigits(id) {
		return id
	}
	return ""
}

// BuildProjectIndex builds a projectNumber -> projectID map from
// cloudresourcemanager.googleapis.com/Project resources and from other assets whose
// CAI Name includes a non-numeric project ID alongside a numeric ancestor.
func BuildProjectIndex(assets []RawAsset) map[string]string {
	index := make(map[string]string)
	for _, a := range assets {
		if a.AssetType == "cloudresourcemanager.googleapis.com/Project" {
			pid := GetString(a.Data, "projectId")
			pnum := GetString(a.Data, "projectNumber")
			if pnum == "" {
				pnum = ExtractProjectNumber(a)
			}
			if pid != "" && pnum != "" && !isAllDigits(pid) {
				index[pnum] = pid
			}
			continue
		}
		num := ExtractProjectNumber(a)
		nameProj := extractSegmentAfter(a.Name, "projects")
		if num != "" && nameProj != "" && !isAllDigits(nameProj) {
			if _, exists := index[num]; !exists {
				index[num] = nameProj
			}
		}
	}
	return index
}

func isAllDigits(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

func extractSegmentAfter(resourcePath, key string) string {
	if resourcePath == "" {
		return ""
	}
	parts := strings.Split(strings.Trim(resourcePath, "/"), "/")
	for i := 0; i < len(parts)-1; i++ {
		if parts[i] == key && parts[i+1] != "" {
			return parts[i+1]
		}
	}
	return ""
}

// NormalizeKMSRef canonicalizes a Cloud KMS CryptoKey or CryptoKeyVersion reference
// (relative path, REST URL, or CAI full resource name) to "//cloudkms.googleapis.com/...".
func NormalizeKMSRef(ref string) string {
	ref = strings.TrimSpace(ref)
	if ref == "" {
		return ""
	}
	if strings.HasPrefix(ref, "//cloudkms.googleapis.com/") {
		return "//cloudkms.googleapis.com/" + strings.TrimLeft(strings.TrimPrefix(ref, "//cloudkms.googleapis.com/"), "/")
	}
	for _, prefix := range []string{
		"https://cloudkms.googleapis.com/v1/",
		"http://cloudkms.googleapis.com/v1/",
		"https://cloudkms.googleapis.com/v1beta1/",
	} {
		if strings.HasPrefix(ref, prefix) {
			return "//cloudkms.googleapis.com/" + strings.TrimLeft(strings.TrimPrefix(ref, prefix), "/")
		}
	}
	ref = strings.TrimLeft(ref, "/")
	return "//cloudkms.googleapis.com/" + ref
}

// KMSKeyFromVersionRef strips "/cryptoKeyVersions/..." from a CryptoKeyVersion reference
// and returns the canonical parent CryptoKey reference. Returns "" if ref is not a version ref.
func KMSKeyFromVersionRef(versionRef string) string {
	norm := NormalizeKMSRef(versionRef)
	idx := strings.Index(norm, "/cryptoKeyVersions/")
	if idx < 0 {
		return ""
	}
	return norm[:idx]
}

// NormalizeComputeRef canonicalizes a Compute Engine resource selfLink or relative path
// to "//compute.googleapis.com/projects/...".
func NormalizeComputeRef(ref string) string {
	ref = strings.TrimSpace(ref)
	if ref == "" {
		return ""
	}
	if strings.HasPrefix(ref, "//compute.googleapis.com/") {
		return "//compute.googleapis.com/" + strings.TrimLeft(strings.TrimPrefix(ref, "//compute.googleapis.com/"), "/")
	}
	for _, prefix := range []string{
		"https://www.googleapis.com/compute/v1/",
		"https://www.googleapis.com/compute/beta/",
		"https://compute.googleapis.com/compute/v1/",
		"https://compute.googleapis.com/compute/beta/",
	} {
		if strings.HasPrefix(ref, prefix) {
			return "//compute.googleapis.com/" + strings.TrimLeft(strings.TrimPrefix(ref, prefix), "/")
		}
	}
	if idx := strings.Index(ref, "projects/"); idx >= 0 {
		return "//compute.googleapis.com/" + ref[idx:]
	}
	ref = strings.TrimLeft(ref, "/")
	return "//compute.googleapis.com/" + ref
}

// ShortResourceName extracts a readable trailing name from a canonical CAI resource name.
func ShortResourceName(fullName string) string {
	trimmed := strings.TrimSpace(fullName)
	if trimmed == "" {
		return ""
	}
	parts := strings.Split(strings.Trim(trimmed, "/"), "/")
	if len(parts) == 0 {
		return trimmed
	}
	return parts[len(parts)-1]
}

// GetString traverses nested maps in m and returns a string value if present.
func GetString(m map[string]any, keys ...string) string {
	v, ok := traverse(m, keys...)
	if !ok {
		return ""
	}
	s, ok := v.(string)
	if !ok {
		return ""
	}
	return s
}

// GetStringSlice traverses nested maps in m and returns a slice of strings if present.
func GetStringSlice(m map[string]any, keys ...string) []string {
	v, ok := traverse(m, keys...)
	if !ok {
		return nil
	}
	switch arr := v.(type) {
	case []string:
		return append([]string(nil), arr...)
	case []any:
		out := make([]string, 0, len(arr))
		for _, item := range arr {
			if s, ok := item.(string); ok {
				out = append(out, s)
			}
		}
		return out
	default:
		return nil
	}
}

// GetInt traverses nested maps in m and returns an integer value if present.
func GetInt(m map[string]any, keys ...string) (int, bool) {
	v, ok := traverse(m, keys...)
	if !ok {
		return 0, false
	}
	switch n := v.(type) {
	case int:
		return n, true
	case int64:
		return int(n), true
	case float64:
		return int(n), true
	case json.Number:
		i, err := n.Int64()
		return int(i), err == nil
	default:
		return 0, false
	}
}

// GetMap traverses nested maps in m and returns the nested map if present.
func GetMap(m map[string]any, keys ...string) map[string]any {
	v, ok := traverse(m, keys...)
	if !ok {
		return nil
	}
	sub, ok := v.(map[string]any)
	if !ok {
		return nil
	}
	return sub
}

// GetBool traverses nested maps in m and returns a boolean value if present.
func GetBool(m map[string]any, keys ...string) (bool, bool) {
	v, ok := traverse(m, keys...)
	if !ok {
		return false, false
	}
	b, ok := v.(bool)
	return b, ok
}

// GetMapSlice traverses nested maps in m and returns a slice of maps if present.
func GetMapSlice(m map[string]any, keys ...string) []map[string]any {
	v, ok := traverse(m, keys...)
	if !ok {
		return nil
	}
	switch arr := v.(type) {
	case []map[string]any:
		return append([]map[string]any(nil), arr...)
	case []any:
		out := make([]map[string]any, 0, len(arr))
		for _, item := range arr {
			if sub, ok := item.(map[string]any); ok && sub != nil {
				out = append(out, sub)
			}
		}
		return out
	default:
		return nil
	}
}

func traverse(m map[string]any, keys ...string) (any, bool) {
	if m == nil || len(keys) == 0 {
		return nil, false
	}
	var cur any = m
	for _, k := range keys {
		asMap, ok := cur.(map[string]any)
		if !ok || asMap == nil {
			return nil, false
		}
		next, exists := asMap[k]
		if !exists {
			return nil, false
		}
		cur = next
	}
	return cur, true
}
