package collectors

import (
	"fmt"

	cdx "github.com/CycloneDX/cyclonedx-go"
	"github.com/ResearchAndDave/gcp-cbom/internal/catalog"
	"github.com/ResearchAndDave/gcp-cbom/internal/cbom"
	"github.com/ResearchAndDave/gcp-cbom/internal/source"
)

const assetTypeVPNTunnel = "compute.googleapis.com/VpnTunnel"

// VPNCollector inventories Compute Engine Cloud VPN tunnels and classifies IKE versions.
type VPNCollector struct{}

func NewVPNCollector() *VPNCollector { return &VPNCollector{} }

func (c *VPNCollector) Name() string { return "vpn" }

func (c *VPNCollector) AssetTypes() []string { return []string{assetTypeVPNTunnel} }

func (c *VPNCollector) Collect(assets []source.RawAsset, b *cbom.Builder) error {
	for _, a := range assets {
		if a.AssetType != assetTypeVPNTunnel {
			continue
		}
		ref := source.NormalizeComputeRef(a.Name)
		ikeVersion := 2
		if v, ok := source.GetInt(a.Data, "ikeVersion"); ok && v > 0 {
			ikeVersion = v
		}
		status := source.GetString(a.Data, "status")
		peerIP := source.GetString(a.Data, "peerIp")

		qStatus := catalog.QuantumStatusVulnerable
		if ikeVersion == 1 {
			qStatus = catalog.QuantumStatusWeak
		}

		props := []cdx.Property{
			{Name: cbom.PropAssetType, Value: assetTypeVPNTunnel},
			{Name: cbom.PropQuantumStatus, Value: qStatus},
			{Name: cbom.PropCNSA2Status, Value: catalog.CNSA2StatusNonCompliant},
			{Name: "gcp:vpn:ike-version", Value: fmt.Sprintf("%d", ikeVersion)},
		}
		if a.Location != "" {
			props = append(props, cdx.Property{Name: "gcp:location", Value: a.Location})
		}
		if status != "" {
			props = append(props, cdx.Property{Name: "gcp:vpn:status", Value: status})
		}
		if peerIP != "" {
			props = append(props, cdx.Property{Name: "gcp:vpn:peer-ip", Value: peerIP})
		}
		props = append(props, HierarchyProps(a)...)

		b.UpsertComponent(cdx.Component{
			BOMRef: ref,
			Type:   cdx.ComponentTypeCryptographicAsset,
			Name:   source.ShortResourceName(ref),
			CryptoProperties: &cdx.CryptoProperties{
				AssetType: cdx.CryptoAssetTypeProtocol,
				ProtocolProperties: &cdx.CryptoProtocolProperties{
					Type:    cdx.CryptoProtocolTypeIKE,
					Version: fmt.Sprintf("%d", ikeVersion),
				},
			},
			Properties: &props,
		})
	}
	return nil
}
