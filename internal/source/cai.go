package source

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"

	asset "cloud.google.com/go/asset/apiv1"
	assetpb "cloud.google.com/go/asset/apiv1/assetpb"
	"google.golang.org/api/iterator"
	"google.golang.org/api/option"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// CAISource fetches resources directly from the Google Cloud Asset Inventory API.
type CAISource struct {
	scope        string
	quotaProject string
}

// NewCAISource creates a live Cloud Asset Inventory source for a GCP scope
// (e.g. "projects/my-project", "folders/123456", or "organizations/789012").
func NewCAISource(scope, quotaProject string) *CAISource {
	return &CAISource{
		scope:        strings.TrimSpace(scope),
		quotaProject: strings.TrimSpace(quotaProject),
	}
}

// Fetch queries Cloud Asset Inventory ListAssets with ContentType=RESOURCE and applies opts.Filter.
func (s *CAISource) Fetch(ctx context.Context, opts FetchOptions) ([]RawAsset, FetchStats, error) {
	var stats FetchStats
	if s.scope == "" {
		return nil, stats, errors.New("GCP scope is required (e.g. projects/<id>, folders/<id>, or organizations/<id>)")
	}

	client, err := asset.NewClient(ctx, quotaClientOptions(s.quotaProject)...)
	if err != nil {
		return nil, stats, wrapAuthErr("create Cloud Asset client", s.scope, err)
	}
	defer client.Close()

	req := &assetpb.ListAssetsRequest{
		Parent:      s.scope,
		ContentType: assetpb.ContentType_RESOURCE,
		AssetTypes:  opts.AssetTypes,
		PageSize:    1000,
	}

	it := client.ListAssets(ctx, req)
	var out []RawAsset
	for {
		resp, err := it.Next()
		if err == iterator.Done {
			break
		}
		if err != nil {
			return nil, stats, wrapAuthErr("list assets from Cloud Asset Inventory", s.scope, err)
		}

		raw := RawAsset{
			Name:      resp.GetName(),
			AssetType: resp.GetAssetType(),
			Ancestors: append([]string(nil), resp.GetAncestors()...),
		}
		if res := resp.GetResource(); res != nil {
			raw.Location = res.GetLocation()
			raw.Parent = res.GetParent()
			if data := res.GetData(); data != nil {
				raw.Data = data.AsMap()
			}
		}

		stats.Scanned++
		if opts.Filter != nil {
			filtered, keep := opts.Filter(raw)
			if !keep {
				stats.Filtered++
				continue
			}
			raw = filtered
		}
		stats.Kept++
		out = append(out, raw)
	}
	return out, stats, nil
}

func resolveQuotaProject(explicit string) string {
	if qp := strings.TrimSpace(explicit); qp != "" {
		return qp
	}
	return strings.TrimSpace(os.Getenv("GOOGLE_CLOUD_QUOTA_PROJECT"))
}

func quotaClientOptions(explicit string) []option.ClientOption {
	if qp := resolveQuotaProject(explicit); qp != "" {
		return []option.ClientOption{option.WithQuotaProject(qp)}
	}
	return nil
}

func wrapAuthErr(op, scope string, err error) error {
	errMsg := err.Error()
	if strings.Contains(errMsg, "USER_PROJECT_DENIED") || strings.Contains(strings.ToLower(errMsg), "quota project") {
		return fmt.Errorf("%s: %w (hint: pass --quota-project <project-id> or set GOOGLE_CLOUD_QUOTA_PROJECT to a project with cloudasset.googleapis.com enabled)", op, err)
	}
	if st, ok := status.FromError(err); ok {
		switch st.Code() {
		case codes.PermissionDenied, codes.Unauthenticated:
			extra := ""
			if strings.HasPrefix(scope, "organizations/") || strings.HasPrefix(scope, "folders/") {
				extra = "; for organization/folder scopes also set --quota-project <project-id>"
			}
			return fmt.Errorf("%s: %w (hint: verify ADC via 'gcloud auth application-default login' and ensure roles/cloudasset.viewer on %s%s)", op, err, scope, extra)
		}
	}
	return fmt.Errorf("%s: %w", op, err)
}
