package source

import (
	"context"
	"fmt"
	"sort"
	"strings"

	"cloud.google.com/go/storage"
	"google.golang.org/api/iterator"
)

// GCSSource streams sharded Cloud Asset Inventory NDJSON/gzipped exports directly from GCS.
type GCSSource struct {
	gcsURI       string
	quotaProject string
}

// NewGCSSource creates an AssetSource reading one or more objects matching gcsURI (gs://bucket/prefix).
func NewGCSSource(gcsURI, quotaProject string) *GCSSource {
	return &GCSSource{
		gcsURI:       strings.TrimSpace(gcsURI),
		quotaProject: strings.TrimSpace(quotaProject),
	}
}

// Fetch lists matching GCS objects sorted deterministically and streams them through the NDJSON decoder.
func (s *GCSSource) Fetch(ctx context.Context, opts FetchOptions) ([]RawAsset, FetchStats, error) {
	var stats FetchStats
	bucket, prefix, ok := ParseGCSURI(s.gcsURI)
	if !ok {
		return nil, stats, fmt.Errorf("invalid GCS URI %q (expected gs://bucket[/prefix])", s.gcsURI)
	}

	client, err := storage.NewClient(ctx, quotaClientOptions(s.quotaProject)...)
	if err != nil {
		return nil, stats, fmt.Errorf("create Cloud Storage client: %w", err)
	}
	defer client.Close()

	bkt := client.Bucket(bucket)
	it := bkt.Objects(ctx, &storage.Query{Prefix: prefix})
	var objectNames []string
	for {
		attrs, err := it.Next()
		if err == iterator.Done {
			break
		}
		if err != nil {
			return nil, stats, fmt.Errorf("list objects in %s: %w", s.gcsURI, err)
		}
		if strings.HasSuffix(attrs.Name, "/") {
			continue
		}
		objectNames = append(objectNames, attrs.Name)
	}
	if len(objectNames) == 0 {
		return nil, stats, fmt.Errorf("no GCS objects found matching %s", s.gcsURI)
	}
	sort.Strings(objectNames)

	typeFilter := makeTypeFilter(opts.AssetTypes)
	var out []RawAsset
	stats.Files = len(objectNames)

	for _, name := range objectNames {
		if err := ctx.Err(); err != nil {
			return nil, stats, err
		}
		rc, err := bkt.Object(name).NewReader(ctx)
		if err != nil {
			return nil, stats, fmt.Errorf("open gs://%s/%s: %w", bucket, name, err)
		}
		err = streamNDJSONOrArray(ctx, rc, typeFilter, opts.Filter, &out, &stats)
		_ = rc.Close()
		if err != nil {
			return nil, stats, fmt.Errorf("gs://%s/%s: %w", bucket, name, err)
		}
	}
	return out, stats, nil
}
