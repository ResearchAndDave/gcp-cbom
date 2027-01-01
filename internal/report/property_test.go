package report

import (
	"bytes"
	"strings"
	"testing"

	cdx "github.com/CycloneDX/cyclonedx-go"
	"github.com/ResearchAndDave/gcp-cbom/internal/catalog"
	"github.com/ResearchAndDave/gcp-cbom/internal/cbom"
	"pgregory.net/rapid"
)

func TestPropSummarizeAccountingAndHTMLSafety(t *testing.T) {
	assetTypes := []cdx.CryptoAssetType{
		cdx.CryptoAssetTypeAlgorithm,
		cdx.CryptoAssetTypeRelatedCryptoMaterial,
		cdx.CryptoAssetTypeCertificate,
		cdx.CryptoAssetTypeProtocol,
	}
	qStatuses := []string{
		catalog.QuantumStatusSafe,
		catalog.QuantumStatusVulnerable,
		catalog.QuantumStatusWeak,
		catalog.QuantumStatusUnknown,
		"",
	}
	cStatuses := []string{
		catalog.CNSA2StatusCompliant,
		catalog.CNSA2StatusNonCompliant,
		catalog.CNSA2StatusUnknown,
		"",
	}
	projects := []string{"proj-a", "proj-b", "proj-<script>alert(1)</script>", ""}

	rapid.Check(t, func(t *rapid.T) {
		n := rapid.IntRange(0, 15).Draw(t, "n")
		comps := make([]cdx.Component, 0, n)
		activeCryptoCount := 0

		for i := 0; i < n; i++ {
			isLinked := rapid.Bool().Draw(t, "linked")
			proj := rapid.SampledFrom(projects).Draw(t, "proj")
			ref := rapid.StringMatching(`comp-[a-z0-9]{1,8}`).Draw(t, "ref") + "-" + string(rune('a'+i))
			name := rapid.SampledFrom([]string{"AES-256-GCM", "RSA-2048", "<script>alert('xss')</script>", "tls-1"}).Draw(t, "name")

			props := []cdx.Property{}
			if proj != "" {
				props = append(props, cdx.Property{Name: "gcp:project", Value: proj})
			}

			if isLinked {
				comps = append(comps, cdx.Component{
					BOMRef:     ref,
					Type:       cdx.ComponentTypeData,
					Name:       name,
					Properties: &props,
				})
				continue
			}

			at := rapid.SampledFrom(assetTypes).Draw(t, "at")
			qs := rapid.SampledFrom(qStatuses).Draw(t, "qs")
			cs := rapid.SampledFrom(cStatuses).Draw(t, "cs")
			if qs != "" {
				props = append(props, cdx.Property{Name: cbom.PropQuantumStatus, Value: qs})
			}
			if cs != "" {
				props = append(props, cdx.Property{Name: cbom.PropCNSA2Status, Value: cs})
			}

			cp := &cdx.CryptoProperties{AssetType: at}
			destroyed := false
			if at == cdx.CryptoAssetTypeRelatedCryptoMaterial {
				destroyed = rapid.Bool().Draw(t, "destroyed")
				state := cdx.CryptoKeyStateActive
				if destroyed {
					state = cdx.CryptoKeyStateDestroyed
				}
				cp.RelatedCryptoMaterialProperties = &cdx.RelatedCryptoMaterialProperties{
					Type:  cdx.RelatedCryptoMaterialTypeSecretKey,
					State: state,
				}
			}
			if !destroyed {
				activeCryptoCount++
			}
			comps = append(comps, cdx.Component{
				BOMRef:           ref,
				Type:             cdx.ComponentTypeCryptographicAsset,
				Name:             name,
				CryptoProperties: cp,
				Properties:       &props,
			})
		}

		bom := &cdx.BOM{
			BOMFormat:   cdx.BOMFormat,
			SpecVersion: cdx.SpecVersion1_6,
			Metadata: &cdx.Metadata{
				Component: &cdx.Component{
					BOMRef: "projects/prop",
					Name:   "projects/<script>bad()</script>",
				},
			},
			Components: &comps,
		}

		sum := Summarize(bom)
		if sum.TotalComponents != len(comps) {
			t.Fatalf("TotalComponents=%d != len(comps)=%d", sum.TotalComponents, len(comps))
		}
		if got := sum.Algorithms + sum.KeyMaterials + sum.Certificates + sum.Protocols + sum.LinkedResources; got != sum.TotalComponents {
			t.Fatalf("component type sum %d != TotalComponents %d", got, sum.TotalComponents)
		}
		if gotQ := sum.QuantumSafe + sum.QuantumVulnerable + sum.WeakOrDeprecated + sum.UnknownStatus; gotQ != activeCryptoCount {
			t.Fatalf("quantum status sum %d != activeCryptoCount %d", gotQ, activeCryptoCount)
		}
		if gotC := sum.CNSA2Compliant + sum.CNSA2NonCompliant + sum.CNSA2Unknown; gotC != activeCryptoCount {
			t.Fatalf("cnsa2 status sum %d != activeCryptoCount %d", gotC, activeCryptoCount)
		}

		var buf bytes.Buffer
		if err := RenderHTML(bom, sum, HTMLOptions{Title: "Report <script>xss()</script>"}, &buf); err != nil {
			t.Fatalf("RenderHTML: %v", err)
		}
		htmlOut := buf.String()
		if strings.Contains(htmlOut, "<script>") {
			t.Fatalf("unescaped <script> tag found in rendered HTML")
		}
		if strings.Contains(htmlOut, "ZgotmplZ") {
			t.Fatalf("html/template ZgotmplZ sentinel found in rendered HTML")
		}
	})
}

func FuzzDecodeSummarizeRenderHTML(f *testing.F) {
	f.Add([]byte(`{"bomFormat":"CycloneDX","specVersion":"1.6","version":1,"metadata":{"component":{"bom-ref":"projects/p","type":"platform","name":"projects/p"}},"components":[{"bom-ref":"alg:aes","type":"cryptographic-asset","name":"AES-256-GCM","cryptoProperties":{"assetType":"algorithm"},"properties":[{"name":"gcp:cbom:quantum-status","value":"quantum-safe"},{"name":"gcp:cbom:cnsa2-status","value":"compliant"}]}]}`))
	f.Add([]byte(`{"bomFormat":"CycloneDX","specVersion":"1.6","components":[{"bom-ref":"<script>","type":"cryptographic-asset","name":"<img src=x onerror=1>","cryptoProperties":{"assetType":"certificate","certificateProperties":{"subjectName":"CN=<script>","notValidAfter":"bad-date"}}}]}`))
	f.Add([]byte(`{}`))
	f.Add([]byte(`not json`))

	f.Fuzz(func(t *testing.T, data []byte) {
		bom, err := cbom.DecodeJSON(bytes.NewReader(data))
		if err != nil || bom == nil {
			return
		}
		sum := Summarize(bom)
		var buf bytes.Buffer
		if err := RenderHTML(bom, sum, HTMLOptions{Title: "Fuzz Report"}, &buf); err != nil {
			t.Fatalf("RenderHTML failed on decoded BOM: %v", err)
		}
		if strings.Contains(buf.String(), "ZgotmplZ") {
			t.Fatalf("ZgotmplZ found in HTML output")
		}
	})
}
