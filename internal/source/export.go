package source

import (
	"context"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"

	asset "cloud.google.com/go/asset/apiv1"
	assetpb "cloud.google.com/go/asset/apiv1/assetpb"
	"cloud.google.com/go/storage"
	"github.com/google/uuid"
	"google.golang.org/api/iterator"
)

// CAIExportSource runs an asynchronous Cloud Asset Inventory ExportAssets operation
// to a unique GCS prefix, streams the sharded NDJSON files via GCSSource, and optionally
// cleans up only the objects written by this run.
type CAIExportSource struct {
	scope        string
	gcsBaseURI   string
	quotaProject string
	cleanup      bool
	logOut       io.Writer
}

// NewCAIExportSource creates an AssetSource backed by CAI ExportAssets -> GCS.
func NewCAIExportSource(scope, gcsBaseURI, quotaProject string, cleanup bool, logOut io.Writer) *CAIExportSource {
	return &CAIExportSource{
		scope:        strings.TrimSpace(scope),
		gcsBaseURI:   strings.TrimSpace(gcsBaseURI),
		quotaProject: strings.TrimSpace(quotaProject),
		cleanup:      cleanup,
		logOut:       logOut,
	}
}

const defaultCleanupTimeout = 2 * time.Minute

// BuildExportRunPrefix constructs a collision-free per-run GCS object prefix and full gs:// URI.
func BuildExportRunPrefix(baseURI, runID string) (bucket, runPrefix, fullURI string, err error) {
	bucket, basePrefix, ok := ParseGCSURI(baseURI)
	if !ok {
		return "", "", "", fmt.Errorf("invalid GCS export URI %q (expected gs://bucket[/prefix])", baseURI)
	}
	cleanRun := sanitizeRunID(runID)
	if cleanRun == "" {
		cleanRun = time.Now().UTC().Format("20060102T150405Z") + "-" + uuid.NewString()[:8]
	}
	trimmedBase := strings.Trim(basePrefix, "/")
	if trimmedBase == "" {
		runPrefix = "gcp-cbom-" + cleanRun + "/assets"
	} else {
		runPrefix = trimmedBase + "/gcp-cbom-" + cleanRun + "/assets"
	}
	fullURI = "gs://" + bucket + "/" + runPrefix
	return bucket, runPrefix, fullURI, nil
}

func sanitizeRunID(raw string) string {
	var b strings.Builder
	for _, r := range strings.TrimSpace(raw) {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '-', r == '_', r == '.':
			b.WriteRune(r)
		case r == '/' || r == '\\':
			b.WriteByte('-')
		}
	}
	return strings.Trim(b.String(), "-.")
}

// Fetch triggers ExportAssets, awaits completion, streams the resulting GCS shards, and optionally cleans up.
func (s *CAIExportSource) Fetch(ctx context.Context, opts FetchOptions) ([]RawAsset, FetchStats, error) {
	var stats FetchStats
	if s.scope == "" {
		return nil, stats, errors.New("GCP scope is required (e.g. projects/<id>, folders/<id>, or organizations/<id>)")
	}

	bucket, runPrefix, fullURI, err := BuildExportRunPrefix(s.gcsBaseURI, "")
	if err != nil {
		return nil, stats, err
	}

	client, err := asset.NewClient(ctx, quotaClientOptions(s.quotaProject)...)
	if err != nil {
		return nil, stats, wrapAuthErr("create Cloud Asset client", s.scope, err)
	}
	defer client.Close()

	req := &assetpb.ExportAssetsRequest{
		Parent:      s.scope,
		ContentType: assetpb.ContentType_RESOURCE,
		AssetTypes:  opts.AssetTypes,
		OutputConfig: &assetpb.OutputConfig{
			Destination: &assetpb.OutputConfig_GcsDestination{
				GcsDestination: &assetpb.GcsDestination{
					ObjectUri: &assetpb.GcsDestination_UriPrefix{
						UriPrefix: fullURI,
					},
				},
			},
		},
	}

	if s.logOut != nil {
		fmt.Fprintf(s.logOut, "Starting CAI ExportAssets for %s -> %s...\n", s.scope, fullURI)
	}

	op, err := client.ExportAssets(ctx, req)
	if err != nil {
		return nil, stats, wrapAuthErr("start CAI ExportAssets", s.scope, err)
	}
	if s.cleanup {
		defer func() {
			if ctx.Err() != nil && s.logOut != nil {
				fmt.Fprintf(s.logOut, "export interrupted (%v); cleaning up %s...\n", ctx.Err(), fullURI)
			}
			cleanCtx, cancel := context.WithTimeout(context.Background(), defaultCleanupTimeout)
			defer cancel()
			if cErr := cleanupGCSPrefix(cleanCtx, bucket, runPrefix, s.quotaProject); cErr != nil && s.logOut != nil {
				fmt.Fprintf(s.logOut, "warning: cleanup of %s failed: %v\n", fullURI, cErr)
			}
		}()
	}

	if _, err := op.Wait(ctx); err != nil {
		return nil, stats, wrapAuthErr("wait for CAI ExportAssets", s.scope, err)
	}

	if s.logOut != nil {
		fmt.Fprintf(s.logOut, "CAI export finished; streaming shards from %s...\n", fullURI)
	}

	return NewGCSSource(fullURI, s.quotaProject).Fetch(ctx, opts)
}

func cleanupGCSPrefix(ctx context.Context, bucket, prefix, quotaProject string) error {
	trimmed := strings.Trim(prefix, "/")
	if trimmed == "" {
		return errors.New("refusing to clean up empty GCS prefix")
	}
	client, err := storage.NewClient(ctx, quotaClientOptions(quotaProject)...)
	if err != nil {
		return err
	}
	defer client.Close()

	bkt := client.Bucket(bucket)
	it := bkt.Objects(ctx, &storage.Query{Prefix: prefix})
	return deleteMatchingObjects(
		func() (string, error) {
			attrs, err := it.Next()
			if err != nil {
				return "", err
			}
			return attrs.Name, nil
		},
		func(name string) error {
			return bkt.Object(name).Delete(ctx)
		},
	)
}

func deleteMatchingObjects(next func() (string, error), del func(name string) error) error {
	var errs []error
	for {
		name, err := next()
		if err == iterator.Done {
			break
		}
		if err != nil {
			errs = append(errs, err)
			break
		}
		if dErr := del(name); dErr != nil && !errors.Is(dErr, storage.ErrObjectNotExist) {
			errs = append(errs, fmt.Errorf("delete %s: %w", name, dErr))
		}
	}
	return errors.Join(errs...)
}
