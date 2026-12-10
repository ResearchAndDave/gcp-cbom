package source

import (
	"compress/gzip"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestNormalizeRefs(t *testing.T) {
	cases := []struct {
		name string
		got  string
		want string
	}{
		{
			name: "kms relative path",
			got:  NormalizeKMSRef("projects/p/locations/us/keyRings/r/cryptoKeys/k"),
			want: "//cloudkms.googleapis.com/projects/p/locations/us/keyRings/r/cryptoKeys/k",
		},
		{
			name: "kms https URL",
			got:  NormalizeKMSRef("https://cloudkms.googleapis.com/v1/projects/p/locations/us/keyRings/r/cryptoKeys/k/cryptoKeyVersions/1"),
			want: "//cloudkms.googleapis.com/projects/p/locations/us/keyRings/r/cryptoKeys/k/cryptoKeyVersions/1",
		},
		{
			name: "kms parent key from version",
			got:  KMSKeyFromVersionRef("//cloudkms.googleapis.com/projects/p/locations/us/keyRings/r/cryptoKeys/k/cryptoKeyVersions/3"),
			want: "//cloudkms.googleapis.com/projects/p/locations/us/keyRings/r/cryptoKeys/k",
		},
		{
			name: "compute selfLink www",
			got:  NormalizeComputeRef("https://www.googleapis.com/compute/v1/projects/p/global/sslPolicies/pol1"),
			want: "//compute.googleapis.com/projects/p/global/sslPolicies/pol1",
		},
		{
			name: "compute selfLink compute host",
			got:  NormalizeComputeRef("https://compute.googleapis.com/compute/v1/projects/p/global/sslCertificates/cert1"),
			want: "//compute.googleapis.com/projects/p/global/sslCertificates/cert1",
		},
	}

	for _, tc := range cases {
		if tc.got != tc.want {
			t.Errorf("%s: got %q, want %q", tc.name, tc.got, tc.want)
		}
	}
}

func TestHierarchyAndGCSHelpers(t *testing.T) {
	a := RawAsset{
		Name:      "//cloudkms.googleapis.com/projects/payments-prod/locations/us/keyRings/r/cryptoKeys/k",
		Ancestors: []string{"projects/654321", "folders/111", "folders/222", "organizations/999"},
	}
	if got := ExtractProject(a); got != "payments-prod" {
		t.Fatalf("expected payments-prod, got %q", got)
	}
	if got := ExtractOrganization(a); got != "999" {
		t.Fatalf("expected org 999, got %q", got)
	}
	folders := ExtractFolders(a)
	if len(folders) != 2 || folders[0] != "111" || folders[1] != "222" {
		t.Fatalf("unexpected folders: %+v", folders)
	}

	bucketAsset := RawAsset{
		Name:      "//storage.googleapis.com/my-bucket",
		Parent:    "//cloudresourcemanager.googleapis.com/projects/777888",
		Ancestors: []string{"projects/777888", "organizations/999"},
	}
	if got := ExtractProject(bucketAsset); got != "777888" {
		t.Fatalf("expected fallback project 777888, got %q", got)
	}

	b, p, ok := ParseGCSURI("gs://org-cbom-bucket/exports/run1/")
	if !ok || b != "org-cbom-bucket" || p != "exports/run1/" {
		t.Fatalf("ParseGCSURI unexpected: ok=%v b=%q p=%q", ok, b, p)
	}
	if _, _, ok := ParseGCSURI("https://storage.googleapis.com/foo"); ok {
		t.Fatalf("expected non-gs URI to fail")
	}

	eb, ep, full, err := BuildExportRunPrefix("gs://org-cbom-bucket/tmp/", "test-run")
	if err != nil {
		t.Fatalf("BuildExportRunPrefix failed: %v", err)
	}
	if eb != "org-cbom-bucket" || ep != "tmp/gcp-cbom-test-run/assets" || full != "gs://org-cbom-bucket/tmp/gcp-cbom-test-run/assets" {
		t.Fatalf("unexpected export run prefix: %q %q %q", eb, ep, full)
	}

	if got := ExtractProjectNumber(bucketAsset); got != "777888" {
		t.Fatalf("expected project number 777888, got %q", got)
	}
	idx := BuildProjectIndex([]RawAsset{
		{
			Name:      "//cloudresourcemanager.googleapis.com/projects/111222",
			AssetType: "cloudresourcemanager.googleapis.com/Project",
			Data:      map[string]any{"projectId": "alpha-proj", "projectNumber": "111222"},
		},
		{
			Name:      "//cloudkms.googleapis.com/projects/beta-proj/locations/us/keyRings/r/cryptoKeys/k",
			AssetType: "cloudkms.googleapis.com/CryptoKey",
			Ancestors: []string{"projects/333444", "organizations/999"},
		},
	})
	if idx["111222"] != "alpha-proj" || idx["333444"] != "beta-proj" {
		t.Fatalf("unexpected BuildProjectIndex: %+v", idx)
	}
}

func TestNDJSONSourceFormatsFilteringAndGzipDirectory(t *testing.T) {
	ndjson := `{"name":"//cloudkms.googleapis.com/projects/p/locations/us/keyRings/r/cryptoKeys/k1","assetType":"cloudkms.googleapis.com/CryptoKey","resource":{"location":"us","data":{"purpose":"ENCRYPT_DECRYPT"}}}
{"name":"//compute.googleapis.com/projects/p/global/sslPolicies/p1","asset_type":"compute.googleapis.com/SslPolicy","resource":{"location":"global","data":{"profile":"MODERN"}}}`

	src := NewNDJSONReaderSource(strings.NewReader(ndjson))
	assets, stats, err := src.Fetch(context.Background(), FetchOptions{
		AssetTypes: []string{"compute.googleapis.com/SslPolicy"},
	})
	if err != nil {
		t.Fatalf("Fetch ndjson failed: %v", err)
	}
	if len(assets) != 1 || assets[0].AssetType != "compute.googleapis.com/SslPolicy" {
		t.Fatalf("unexpected filtered assets: %+v", assets)
	}
	if stats.Scanned != 1 || stats.Kept != 1 || stats.Filtered != 0 {
		t.Fatalf("unexpected stats: %+v", stats)
	}
	if got := GetString(assets[0].Data, "profile"); got != "MODERN" {
		t.Fatalf("expected profile MODERN, got %q", got)
	}

	// JSON array + large line (> 64 KiB)
	bigPad := strings.Repeat("a", 80*1024)
	jsonArr := `[{"name":"//storage.googleapis.com/b1","assetType":"storage.googleapis.com/Bucket","resource":{"data":{"description":"` + bigPad + `"}}}]`
	arrSrc := NewNDJSONReaderSource(strings.NewReader(jsonArr))
	arrAssets, _, err := arrSrc.Fetch(context.Background(), FetchOptions{})
	if err != nil {
		t.Fatalf("Fetch json array failed: %v", err)
	}
	if len(arrAssets) != 1 || len(GetString(arrAssets[0].Data, "description")) != len(bigPad) {
		t.Fatalf("expected 1 large asset, got %d", len(arrAssets))
	}

	// Multi-file directory containing plain NDJSON + gzipped NDJSON + FilterFunc
	dir := t.TempDir()
	part1 := filepath.Join(dir, "part1.ndjson")
	part2 := filepath.Join(dir, "part2.ndjson.gz")
	if err := os.WriteFile(part1, []byte(`{"name":"//compute.googleapis.com/projects/p1/global/sslPolicies/pol1","assetType":"compute.googleapis.com/SslPolicy","resource":{"data":{"profile":"RESTRICTED"}}}`+"\n"), 0o600); err != nil {
		t.Fatalf("write part1: %v", err)
	}
	f2, err := os.Create(part2)
	if err != nil {
		t.Fatalf("create part2: %v", err)
	}
	gz := gzip.NewWriter(f2)
	_, _ = gz.Write([]byte(`{"name":"//storage.googleapis.com/drop-me","assetType":"storage.googleapis.com/Bucket","resource":{"data":{"name":"drop-me"}}}` + "\n"))
	_ = gz.Close()
	_ = f2.Close()

	dirSrc := NewNDJSONFileSource(dir)
	dirAssets, dirStats, err := dirSrc.Fetch(context.Background(), FetchOptions{
		Filter: func(a RawAsset) (RawAsset, bool) {
			if a.AssetType == "storage.googleapis.com/Bucket" {
				return RawAsset{}, false
			}
			return a, true
		},
	})
	if err != nil {
		t.Fatalf("dir Fetch failed: %v", err)
	}
	if dirStats.Files != 2 || dirStats.Scanned != 2 || dirStats.Kept != 1 || dirStats.Filtered != 1 {
		t.Fatalf("unexpected dir stats: %+v", dirStats)
	}
	if len(dirAssets) != 1 || dirAssets[0].Name != "//compute.googleapis.com/projects/p1/global/sslPolicies/pol1" {
		t.Fatalf("unexpected dir assets: %+v", dirAssets)
	}

	// Glob + comma-separated resolution
	globSrc := NewNDJSONFileSource(filepath.Join(dir, "*.ndjson") + "," + part2)
	globAssets, globStats, err := globSrc.Fetch(context.Background(), FetchOptions{})
	if err != nil {
		t.Fatalf("glob+comma Fetch failed: %v", err)
	}
	if globStats.Files != 2 || len(globAssets) != 2 {
		t.Fatalf("unexpected glob+comma result: files=%d len=%d", globStats.Files, len(globAssets))
	}
}
