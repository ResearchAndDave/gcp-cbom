package source

import (
	"context"
	"errors"
	"strings"
	"testing"

	"cloud.google.com/go/storage"
	"google.golang.org/api/iterator"
	"pgregory.net/rapid"
)

func TestPropNormalizeRefsIdempotent(t *testing.T) {
	prefixGen := rapid.SampledFrom([]string{
		"", "/", "///",
		"https://cloudkms.googleapis.com/v1/",
		"http://cloudkms.googleapis.com/v1/",
		"//cloudkms.googleapis.com/",
		"https://www.googleapis.com/compute/v1/",
		"//compute.googleapis.com/",
	})
	bodyGen := rapid.StringMatching(`[a-zA-Z0-9/_-]{1,32}`)

	rapid.Check(t, func(t *rapid.T) {
		raw := prefixGen.Draw(t, "prefix") + bodyGen.Draw(t, "body")

		kmsOnce := NormalizeKMSRef(raw)
		kmsTwice := NormalizeKMSRef(kmsOnce)
		if kmsOnce != kmsTwice {
			t.Fatalf("NormalizeKMSRef not idempotent on %q: %q -> %q", raw, kmsOnce, kmsTwice)
		}
		if !strings.HasPrefix(kmsOnce, "//cloudkms.googleapis.com/") || strings.HasPrefix(kmsOnce, "//cloudkms.googleapis.com///") {
			t.Fatalf("unexpected KMS prefix: %q", kmsOnce)
		}

		compOnce := NormalizeComputeRef(raw)
		compTwice := NormalizeComputeRef(compOnce)
		if compOnce != compTwice {
			t.Fatalf("NormalizeComputeRef not idempotent on %q: %q -> %q", raw, compOnce, compTwice)
		}
		if !strings.HasPrefix(compOnce, "//compute.googleapis.com/") || strings.HasPrefix(compOnce, "//compute.googleapis.com///") {
			t.Fatalf("unexpected Compute prefix: %q", compOnce)
		}
	})
}

func TestPropBuildExportRunPrefixSafety(t *testing.T) {
	baseURIGen := rapid.SampledFrom([]string{
		"gs://my-bucket",
		"gs://my-bucket/exports",
		"gs://my-bucket/a/b/c/",
	})
	adversarialRunIDs := rapid.OneOf(
		rapid.SampledFrom([]string{"", "   ", "/", "///", "../escape", "../../..", "run/with\\slashes", "run\nwith\tcontrols"}),
		rapid.String(),
	)

	rapid.Check(t, func(t *rapid.T) {
		baseURI := baseURIGen.Draw(t, "baseURI")
		runID := adversarialRunIDs.Draw(t, "runID")

		bucket, runPrefix, fullURI, err := BuildExportRunPrefix(baseURI, runID)
		if err != nil {
			t.Fatalf("BuildExportRunPrefix(%q, %q) failed: %v", baseURI, runID, err)
		}
		if bucket == "" || runPrefix == "" {
			t.Fatalf("empty bucket=%q or runPrefix=%q", bucket, runPrefix)
		}
		if strings.Contains(runPrefix, "..") || strings.Contains(runPrefix, "//") || strings.Contains(runPrefix, "\\") {
			t.Fatalf("unsafe runPrefix %q from runID %q", runPrefix, runID)
		}
		if fullURI != "gs://"+bucket+"/"+runPrefix {
			t.Fatalf("mismatched fullURI %q != gs://%s/%s", fullURI, bucket, runPrefix)
		}
	})
}

func TestDeleteMatchingObjectsBestEffort(t *testing.T) {
	names := []string{"a/1.ndjson", "a/2.ndjson", "a/3.ndjson", "a/4.ndjson"}
	idx := 0
	var deleted []string
	errBoom := errors.New("transient 500")

	err := deleteMatchingObjects(
		func() (string, error) {
			if idx >= len(names) {
				return "", iterator.Done
			}
			n := names[idx]
			idx++
			return n, nil
		},
		func(name string) error {
			deleted = append(deleted, name)
			switch name {
			case "a/1.ndjson":
				return storage.ErrObjectNotExist // ignored
			case "a/2.ndjson":
				return errBoom // collected, loop continues
			default:
				return nil
			}
		},
	)

	if !errors.Is(err, errBoom) {
		t.Fatalf("expected joined error wrapping %v, got %v", errBoom, err)
	}
	if len(deleted) != len(names) {
		t.Fatalf("expected all %d objects attempted despite error, deleted=%v", len(names), deleted)
	}
}

func FuzzStreamNDJSONOrArray(f *testing.F) {
	f.Add([]byte(`{"name":"//cloudkms.googleapis.com/projects/p/locations/us/keyRings/r/cryptoKeys/k","assetType":"cloudkms.googleapis.com/CryptoKey","resource":{"location":"us","data":{"primary":{"algorithm":"AES_256_GCM"}}}}`+"\n"), "")
	f.Add([]byte(`[{"name":"//compute.googleapis.com/projects/p/global/sslPolicies/s1","assetType":"compute.googleapis.com/SslPolicy","resource":{"data":{"profile":"MODERN"}}}]`), "")
	f.Add([]byte("   \n\n  "), "")
	f.Add([]byte("{malformed json"), "")
	f.Add([]byte("[{]"), "cloudkms")

	f.Fuzz(func(t *testing.T, data []byte, filter string) {
		var out []RawAsset
		var stats FetchStats
		var fn FilterFunc
		if filter != "" {
			fn = func(a RawAsset) (RawAsset, bool) {
				return a, strings.Contains(a.AssetType, filter)
			}
		}
		_ = streamNDJSONOrArray(context.Background(), strings.NewReader(string(data)), nil, fn, &out, &stats)
	})
}
