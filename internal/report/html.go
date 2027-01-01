package report

import (
	_ "embed"
	"fmt"
	"html/template"
	"io"
	"math"
	"sort"
	"strconv"
	"strings"
	"time"

	cdx "github.com/CycloneDX/cyclonedx-go"
	"github.com/ResearchAndDave/gcp-cbom/internal/catalog"
	"github.com/ResearchAndDave/gcp-cbom/internal/cbom"
)

//go:embed tufte.html.tmpl
var tufteHTMLTemplate string

var parsedTufteTmpl = template.Must(template.New("tufte").Parse(tufteHTMLTemplate))

// HTMLOptions configures rendering of the Tufte-style HTML CBOM report.
type HTMLOptions struct {
	Title string
}

// PostureBar represents SVG coordinates for a horizontal stacked bar.
type PostureBar struct {
	TotalWidth int
	HasData    bool
	SafeX      float64
	SafeW      float64
	VulnX      float64
	VulnW      float64
	WeakX      float64
	WeakW      float64
	UnknownX   float64
	UnknownW   float64
	SafePct    string
	VulnPct    string
	WeakPct    string
	UnknownPct string
}

// ProjectRow extends ProjectSummary with a small-multiple proportional bar.
type ProjectRow struct {
	ProjectSummary
	Bar PostureBar
}

// AlgorithmRow summarizes a normalized cryptographic algorithm and its reference count.
type AlgorithmRow struct {
	Name          string
	OID           string
	Primitive     string
	Mode          string
	ClassicalBits string
	NISTLevel     string
	Status        string
	StatusClass   string
	CNSA2Status   string
	CNSA2Class    string
	UsageCount    int
}

// KMSKeyRow summarizes a Cloud KMS CryptoKey and its child versions.
type KMSKeyRow struct {
	BOMRef          string
	Name            string
	Project         string
	Location        string
	KeyRing         string
	Purpose         string
	ProtectionLevel string
	Algorithm       string
	Rotation        string
	ActiveVersions  int
	TotalVersions   int
	DestroyedCount  int
	Status          string
	StatusClass     string
}

// KMSTimelineDot is a single version point on the KMS rotation timeline SVG.
type KMSTimelineDot struct {
	X       float64
	Y       float64
	LabelY  float64
	Label   string
	State   string
	Active  bool
	Created string
}

// KMSTimelineTrack is one horizontal key track in the KMS rotation timeline SVG.
type KMSTimelineTrack struct {
	Label string
	Y     float64
	Dots  []KMSTimelineDot
}

// KMSTimelineData holds precomputed SVG coordinates for the KMS rotation dot-plot.
type KMSTimelineData struct {
	HasData bool
	Width   int
	Height  int
	PlotX1  float64
	PlotX2  float64
	AxisY   float64
	MinDate string
	MidDate string
	MaxDate string
	Tracks  []KMSTimelineTrack
}

// CMEKResourceRow represents a single GCP resource protected by a KMS key.
type CMEKResourceRow struct {
	Name     string
	Service  string
	Project  string
	Location string
	BOMRef   string
}

// CMEKGroupRow groups CMEK-protected GCP resources by their backing KMS key.
type CMEKGroupRow struct {
	KeyRef          string
	KeyName         string
	KeyProject      string
	ProtectionLevel string
	Algorithm       string
	Status          string
	StatusClass     string
	Resources       []CMEKResourceRow
}

// CertRow summarizes an X.509 certificate component.
type CertRow struct {
	Name        string
	Project     string
	Role        string
	Subject     string
	Issuer      string
	NotAfter    string
	DaysLeft    string
	Expired     bool
	Status      string
	StatusClass string
}

// ProtocolRow summarizes a TLS, Cloud SQL TLS, or Cloud VPN IKE component.
type ProtocolRow struct {
	Name        string
	Project     string
	Service     string
	Type        string
	Version     string
	Detail      string
	CipherCount int
	Status      string
	StatusClass string
}

// FindingRow wraps Finding with a CSS class for restrained small-caps display.
type FindingRow struct {
	Finding
	SeverityClass string
}

// AppendixRow is a micro-level entry for the collapsible component appendix.
type AppendixRow struct {
	BOMRef    string
	Name      string
	Type      string
	AssetType string
	Project   string
	Status    string
}

// HTMLReportData is the complete, precomputed view model rendered into tufte.html.tmpl.
type HTMLReportData struct {
	Title           string
	Scope           string
	SpecVersion     string
	SerialNumber    string
	GeneratedAt     string
	ToolVersion     string
	ActiveCryptoSum int
	Summary         Summary
	PostureBar      PostureBar
	Projects        []ProjectRow
	Algorithms      []AlgorithmRow
	KMSKeys         []KMSKeyRow
	KMSTimeline     KMSTimelineData
	CMEKGroups      []CMEKGroupRow
	Certificates    []CertRow
	Protocols       []ProtocolRow
	Findings        []FindingRow
	Appendix        []AppendixRow
}

// RenderHTML builds HTMLReportData and writes a self-contained Edward Tufte-style HTML5 report to w.
func RenderHTML(bom *cdx.BOM, sum Summary, opts HTMLOptions, w io.Writer) error {
	data := BuildHTMLReportData(bom, sum, opts)
	if err := parsedTufteTmpl.Execute(w, data); err != nil {
		return fmt.Errorf("render Tufte HTML report: %w", err)
	}
	return nil
}

// BuildHTMLReportData transforms a CycloneDX BOM and Summary into precomputed Tufte report sections and SVG geometry.
func BuildHTMLReportData(bom *cdx.BOM, sum Summary, opts HTMLOptions) HTMLReportData {
	data := HTMLReportData{
		Title:       strings.TrimSpace(opts.Title),
		Scope:       sum.Scope,
		SpecVersion: "1.6",
		Summary:     sum,
	}
	if data.Scope == "" {
		data.Scope = "gcp-environment"
	}
	if data.Title == "" {
		data.Title = "Cryptographic Bill of Materials — " + data.Scope
	}
	if bom != nil {
		if bom.SpecVersion != 0 {
			data.SpecVersion = bom.SpecVersion.String()
		}
		data.SerialNumber = bom.SerialNumber
		if bom.Metadata != nil {
			if bom.Metadata.Timestamp != "" {
				data.GeneratedAt = bom.Metadata.Timestamp
			}
			if bom.Metadata.Tools != nil && bom.Metadata.Tools.Components != nil {
				for _, tc := range *bom.Metadata.Tools.Components {
					if tc.Name == "gcp-cbom" && tc.Version != "" {
						data.ToolVersion = tc.Version
						break
					}
				}
			}
		}
	}
	if data.GeneratedAt == "" {
		data.GeneratedAt = time.Now().UTC().Format(time.RFC3339)
	}
	if data.ToolVersion == "" {
		data.ToolVersion = "gcp-cbom"
	}

	data.ActiveCryptoSum = sum.QuantumSafe + sum.QuantumVulnerable + sum.WeakOrDeprecated + sum.UnknownStatus
	data.PostureBar = buildPostureBar(540, sum.QuantumSafe, sum.QuantumVulnerable, sum.WeakOrDeprecated, sum.UnknownStatus)

	data.Projects = make([]ProjectRow, 0, len(sum.ByProject))
	for _, ps := range sum.ByProject {
		unk := ps.CryptoAssets - (ps.QuantumSafe + ps.QuantumVulnerable + ps.WeakOrDeprecated)
		if unk < 0 {
			unk = 0
		}
		data.Projects = append(data.Projects, ProjectRow{
			ProjectSummary: ps,
			Bar:            buildPostureBar(120, ps.QuantumSafe, ps.QuantumVulnerable, ps.WeakOrDeprecated, unk),
		})
	}

	data.Findings = make([]FindingRow, 0, len(sum.Findings))
	for _, f := range sum.Findings {
		data.Findings = append(data.Findings, FindingRow{
			Finding:       f,
			SeverityClass: severityClass(f.Severity),
		})
	}

	if bom == nil || bom.Components == nil {
		return data
	}

	comps := *bom.Components
	compByRef := make(map[string]cdx.Component, len(comps))
	for _, c := range comps {
		if c.BOMRef != "" {
			compByRef[c.BOMRef] = c
		}
	}
	revDeps := buildReverseDeps(bom)

	// Algorithms
	for _, c := range comps {
		if c.CryptoProperties == nil || c.CryptoProperties.AssetType != cdx.CryptoAssetTypeAlgorithm {
			continue
		}
		ap := c.CryptoProperties.AlgorithmProperties
		prim, mode, cBits, nist := "", "", "—", "—"
		if ap != nil {
			prim = string(ap.Primitive)
			mode = string(ap.Mode)
			if ap.ClassicalSecurityLevel != nil && *ap.ClassicalSecurityLevel > 0 {
				cBits = fmt.Sprintf("%d", *ap.ClassicalSecurityLevel)
			}
			if ap.NistQuantumSecurityLevel != nil {
				nist = fmt.Sprintf("L%d", *ap.NistQuantumSecurityLevel)
			}
		}
		oid := c.CryptoProperties.OID
		if oid == "" {
			oid = "—"
		}
		if mode == "" {
			mode = "—"
		}
		qStatus := cbom.GetProperty(c, cbom.PropQuantumStatus)
		if qStatus == "" {
			qStatus = catalog.QuantumStatusUnknown
		}
		cnsa2Status, cnsa2Class := cnsa2Display(cbom.GetProperty(c, cbom.PropCNSA2Status))
		data.Algorithms = append(data.Algorithms, AlgorithmRow{
			Name:          c.Name,
			OID:           oid,
			Primitive:     prim,
			Mode:          mode,
			ClassicalBits: cBits,
			NISTLevel:     nist,
			Status:        qStatus,
			StatusClass:   statusClass(qStatus),
			CNSA2Status:   cnsa2Status,
			CNSA2Class:    cnsa2Class,
			UsageCount:    len(revDeps[c.BOMRef]),
		})
	}
	sort.Slice(data.Algorithms, func(i, j int) bool {
		if data.Algorithms[i].UsageCount != data.Algorithms[j].UsageCount {
			return data.Algorithms[i].UsageCount > data.Algorithms[j].UsageCount
		}
		return data.Algorithms[i].Name < data.Algorithms[j].Name
	})

	// KMS keys & version timeline
	data.KMSKeys, data.KMSTimeline = buildKMSSections(bom, comps, compByRef)

	// CMEK groups
	data.CMEKGroups = buildCMEKSections(bom, comps, compByRef)

	// Certificates & Protocols
	for _, c := range comps {
		if c.CryptoProperties == nil {
			continue
		}
		switch c.CryptoProperties.AssetType {
		case cdx.CryptoAssetTypeCertificate:
			cp := c.CryptoProperties.CertificateProperties
			subj, iss, notAfter := "—", "—", "—"
			if cp != nil {
				if cp.SubjectName != "" {
					subj = cp.SubjectName
				}
				if cp.IssuerName != "" {
					iss = cp.IssuerName
				}
				if cp.NotValidAfter != "" {
					notAfter = shortDate(cp.NotValidAfter)
				}
			}
			role := cbom.GetProperty(c, "gcp:cert:role")
			if role == "" {
				role = shortServiceName(cbom.GetProperty(c, cbom.PropAssetType))
			}
			days := cbom.GetProperty(c, "gcp:cert:days-until-expiry")
			if days == "" {
				days = "—"
			} else {
				days += "d"
			}
			qStatus := statusOrDefault(cbom.GetProperty(c, cbom.PropQuantumStatus))
			projOrSource := projectOrSource(c)
			data.Certificates = append(data.Certificates, CertRow{
				Name:        c.Name,
				Project:     projOrSource,
				Role:        role,
				Subject:     subj,
				Issuer:      iss,
				NotAfter:    notAfter,
				DaysLeft:    days,
				Expired:     cbom.GetProperty(c, "gcp:cert:expired") == "true",
				Status:      qStatus,
				StatusClass: statusClass(qStatus),
			})

		case cdx.CryptoAssetTypeProtocol:
			pp := c.CryptoProperties.ProtocolProperties
			pType, pVer := "protocol", "—"
			cipherCount := 0
			if pp != nil {
				if pp.Type != "" {
					pType = strings.ToUpper(string(pp.Type))
				}
				if pp.Version != "" {
					pVer = pp.Version
				}
				if pp.CipherSuites != nil {
					cipherCount = len(*pp.CipherSuites)
				}
			}
			assetType := cbom.GetProperty(c, cbom.PropAssetType)
			detail := protocolDetail(c, assetType)
			qStatus := statusOrDefault(cbom.GetProperty(c, cbom.PropQuantumStatus))
			data.Protocols = append(data.Protocols, ProtocolRow{
				Name:        c.Name,
				Project:     projectOrSource(c),
				Service:     shortServiceName(assetType),
				Type:        pType,
				Version:     pVer,
				Detail:      detail,
				CipherCount: cipherCount,
				Status:      qStatus,
				StatusClass: statusClass(qStatus),
			})
		}
	}

	// Appendix
	data.Appendix = make([]AppendixRow, 0, len(comps))
	for _, c := range comps {
		data.Appendix = append(data.Appendix, AppendixRow{
			BOMRef:    c.BOMRef,
			Name:      c.Name,
			Type:      string(c.Type),
			AssetType: dashIfEmpty(cbom.GetProperty(c, cbom.PropAssetType)),
			Project:   projectOrSource(c),
			Status:    dashIfEmpty(cbom.GetProperty(c, cbom.PropQuantumStatus)),
		})
	}
	sort.Slice(data.Appendix, func(i, j int) bool {
		return data.Appendix[i].BOMRef < data.Appendix[j].BOMRef
	})

	return data
}

func buildKMSSections(bom *cdx.BOM, comps []cdx.Component, compByRef map[string]cdx.Component) ([]KMSKeyRow, KMSTimelineData) {
	depsMap := make(map[string][]string)
	if bom.Dependencies != nil {
		for _, d := range *bom.Dependencies {
			if d.Dependencies != nil {
				depsMap[d.Ref] = append(depsMap[d.Ref], *d.Dependencies...)
			}
		}
	}

	type verPoint struct {
		label   string
		state   string
		active  bool
		created time.Time
		hasTime bool
		rawDate string
	}
	type keyGroup struct {
		row    KMSKeyRow
		points []verPoint
	}

	var groups []keyGroup
	var minT, maxT time.Time
	hasTimes := false

	for _, c := range comps {
		if cbom.GetProperty(c, cbom.PropAssetType) != "cloudkms.googleapis.com/CryptoKey" {
			continue
		}
		qStatus := statusOrDefault(cbom.GetProperty(c, cbom.PropQuantumStatus))
		alg := cbom.GetProperty(c, "gcp:kms:template-algorithm")
		row := KMSKeyRow{
			BOMRef:          c.BOMRef,
			Name:            c.Name,
			Project:         dashIfEmpty(cbom.GetProperty(c, "gcp:project")),
			Location:        dashIfEmpty(cbom.GetProperty(c, "gcp:location")),
			KeyRing:         extractKMSRing(c.BOMRef),
			Purpose:         dashIfEmpty(cbom.GetProperty(c, "gcp:kms:purpose")),
			ProtectionLevel: dashIfEmpty(cbom.GetProperty(c, "gcp:kms:protection-level")),
			Algorithm:       dashIfEmpty(alg),
			Rotation:        humanizeRotation(cbom.GetProperty(c, "gcp:kms:rotation-period")),
			Status:          qStatus,
			StatusClass:     statusClass(qStatus),
		}

		// Find child CryptoKeyVersions via dependencies or BOMRef prefix.
		seenVer := make(map[string]bool)
		var verComps []cdx.Component
		for _, depRef := range depsMap[c.BOMRef] {
			if vc, ok := compByRef[depRef]; ok && cbom.GetProperty(vc, cbom.PropAssetType) == "cloudkms.googleapis.com/CryptoKeyVersion" {
				if !seenVer[vc.BOMRef] {
					seenVer[vc.BOMRef] = true
					verComps = append(verComps, vc)
				}
			}
		}
		prefix := c.BOMRef + "/cryptoKeyVersions/"
		for _, vc := range comps {
			if strings.HasPrefix(vc.BOMRef, prefix) && !seenVer[vc.BOMRef] {
				seenVer[vc.BOMRef] = true
				verComps = append(verComps, vc)
			}
		}

		var pts []verPoint
		for _, vc := range verComps {
			row.TotalVersions++
			state := strings.ToUpper(cbom.GetProperty(vc, "gcp:kms:state"))
			active := state == "ENABLED"
			if active {
				row.ActiveVersions++
			} else if state == "DESTROYED" {
				row.DestroyedCount++
			}
			if row.Algorithm == "—" {
				if va := cbom.GetProperty(vc, "gcp:kms:algorithm"); va != "" {
					row.Algorithm = va
				}
			}
			var createdStr string
			var createdTime time.Time
			var okTime bool
			if vc.CryptoProperties != nil && vc.CryptoProperties.RelatedCryptoMaterialProperties != nil {
				createdStr = vc.CryptoProperties.RelatedCryptoMaterialProperties.CreationDate
				if createdStr != "" {
					if parsed, err := time.Parse(time.RFC3339Nano, createdStr); err == nil {
						createdTime = parsed.UTC()
						okTime = true
						if !hasTimes {
							minT, maxT = createdTime, createdTime
							hasTimes = true
						} else {
							if createdTime.Before(minT) {
								minT = createdTime
							}
							if createdTime.After(maxT) {
								maxT = createdTime
							}
						}
					}
				}
			}
			vLabel := shortVersionLabel(vc.BOMRef, vc.Name)
			pts = append(pts, verPoint{
				label:   vLabel,
				state:   state,
				active:  active,
				created: createdTime,
				hasTime: okTime,
				rawDate: shortDate(createdStr),
			})
		}

		sort.Slice(pts, func(i, j int) bool {
			if pts[i].hasTime && pts[j].hasTime && !pts[i].created.Equal(pts[j].created) {
				return pts[i].created.Before(pts[j].created)
			}
			return pts[i].label < pts[j].label
		})

		groups = append(groups, keyGroup{row: row, points: pts})
	}

	sort.Slice(groups, func(i, j int) bool {
		if groups[i].row.Project != groups[j].row.Project {
			return groups[i].row.Project < groups[j].row.Project
		}
		return groups[i].row.Name < groups[j].row.Name
	})

	rows := make([]KMSKeyRow, 0, len(groups))
	for _, g := range groups {
		rows = append(rows, g.row)
	}

	tl := KMSTimelineData{
		Width:  640,
		PlotX1: 215,
		PlotX2: 615,
	}
	if !hasTimes || len(groups) == 0 {
		return rows, tl
	}

	// Pad time span cleanly if all versions share the same instant.
	if maxT.Sub(minT) < 24*time.Hour {
		minT = minT.Add(-12 * time.Hour)
		maxT = maxT.Add(12 * time.Hour)
	}
	span := maxT.Sub(minT).Seconds()
	midT := minT.Add(time.Duration(span/2) * time.Second)

	tl.HasData = true
	tl.MinDate = minT.Format("2006-01-02")
	tl.MidDate = midT.Format("2006-01-02")
	tl.MaxDate = maxT.Format("2006-01-02")

	rowHeight := 30.0
	topPad := 24.0
	for idx, g := range groups {
		y := topPad + float64(idx)*rowHeight
		trackLabel := g.row.Project + " / " + g.row.Name
		if len(trackLabel) > 30 {
			trackLabel = trackLabel[:29] + "…"
		}
		var dots []KMSTimelineDot
		lastX := -100.0
		staggerDown := false
		for _, p := range g.points {
			if !p.hasTime {
				continue
			}
			frac := p.created.Sub(minT).Seconds() / span
			x := round1(tl.PlotX1 + frac*(tl.PlotX2-tl.PlotX1))
			labelY := y - 8
			if math.Abs(x-lastX) < 18 {
				staggerDown = !staggerDown
				if staggerDown {
					labelY = y + 14
				}
			} else {
				staggerDown = false
			}
			lastX = x
			dots = append(dots, KMSTimelineDot{
				X:       x,
				Y:       y,
				LabelY:  labelY,
				Label:   p.label,
				State:   p.state,
				Active:  p.active,
				Created: p.rawDate,
			})
		}
		tl.Tracks = append(tl.Tracks, KMSTimelineTrack{
			Label: trackLabel,
			Y:     y,
			Dots:  dots,
		})
	}
	tl.AxisY = topPad + float64(len(groups))*rowHeight + 4
	tl.Height = int(tl.AxisY + 26)
	return rows, tl
}

func buildCMEKSections(bom *cdx.BOM, comps []cdx.Component, compByRef map[string]cdx.Component) []CMEKGroupRow {
	depsMap := make(map[string][]string)
	if bom.Dependencies != nil {
		for _, d := range *bom.Dependencies {
			if d.Dependencies != nil {
				depsMap[d.Ref] = append(depsMap[d.Ref], *d.Dependencies...)
			}
		}
	}

	groupMap := make(map[string]*CMEKGroupRow)
	for _, c := range comps {
		if cbom.GetProperty(c, "gcp:cmek:enabled") != "true" {
			continue
		}
		resRow := CMEKResourceRow{
			Name:     c.Name,
			Service:  shortServiceName(cbom.GetProperty(c, cbom.PropAssetType)),
			Project:  dashIfEmpty(cbom.GetProperty(c, "gcp:project")),
			Location: dashIfEmpty(cbom.GetProperty(c, "gcp:location")),
			BOMRef:   c.BOMRef,
		}

		targets := depsMap[c.BOMRef]
		if len(targets) == 0 {
			if raw := cbom.GetProperty(c, "gcp:cmek:kms-key-ref"); raw != "" {
				targets = strings.Split(raw, ",")
			}
		}
		for _, target := range targets {
			target = strings.TrimSpace(target)
			if !strings.Contains(target, "cloudkms.googleapis.com/") {
				continue
			}
			grp, ok := groupMap[target]
			if !ok {
				keyComp := compByRef[target]
				kName := target
				if keyComp.Name != "" {
					kName = keyComp.Name
				} else {
					parts := strings.Split(strings.Trim(target, "/"), "/")
					if len(parts) > 0 {
						kName = parts[len(parts)-1]
					}
				}
				qStatus := statusOrDefault(cbom.GetProperty(keyComp, cbom.PropQuantumStatus))
				alg := cbom.GetProperty(keyComp, "gcp:kms:template-algorithm")
				if alg == "" {
					alg = cbom.GetProperty(keyComp, "gcp:kms:algorithm")
				}
				grp = &CMEKGroupRow{
					KeyRef:          target,
					KeyName:         kName,
					KeyProject:      dashIfEmpty(cbom.GetProperty(keyComp, "gcp:project")),
					ProtectionLevel: dashIfEmpty(cbom.GetProperty(keyComp, "gcp:kms:protection-level")),
					Algorithm:       dashIfEmpty(alg),
					Status:          qStatus,
					StatusClass:     statusClass(qStatus),
				}
				groupMap[target] = grp
			}
			grp.Resources = append(grp.Resources, resRow)
		}
	}

	out := make([]CMEKGroupRow, 0, len(groupMap))
	for _, g := range groupMap {
		sort.Slice(g.Resources, func(i, j int) bool {
			return g.Resources[i].Name < g.Resources[j].Name
		})
		out = append(out, *g)
	}
	sort.Slice(out, func(i, j int) bool {
		if len(out[i].Resources) != len(out[j].Resources) {
			return len(out[i].Resources) > len(out[j].Resources)
		}
		return out[i].KeyName < out[j].KeyName
	})
	return out
}

func buildPostureBar(width, safe, vuln, weak, unk int) PostureBar {
	total := safe + vuln + weak + unk
	bar := PostureBar{TotalWidth: width}
	if total <= 0 {
		return bar
	}
	bar.HasData = true
	w := float64(width)
	tf := float64(total)

	bar.SafeW = round1(w * float64(safe) / tf)
	bar.VulnW = round1(w * float64(vuln) / tf)
	bar.WeakW = round1(w * float64(weak) / tf)
	bar.UnknownW = round1(w - bar.SafeW - bar.VulnW - bar.WeakW)
	if bar.UnknownW < 0 {
		bar.UnknownW = 0
	}

	bar.SafeX = 0
	bar.VulnX = round1(bar.SafeX + bar.SafeW)
	bar.WeakX = round1(bar.VulnX + bar.VulnW)
	bar.UnknownX = round1(bar.WeakX + bar.WeakW)

	bar.SafePct = fmt.Sprintf("%.0f%%", 100*float64(safe)/tf)
	bar.VulnPct = fmt.Sprintf("%.0f%%", 100*float64(vuln)/tf)
	bar.WeakPct = fmt.Sprintf("%.0f%%", 100*float64(weak)/tf)
	bar.UnknownPct = fmt.Sprintf("%.0f%%", 100*float64(unk)/tf)
	return bar
}

func round1(v float64) float64 {
	return math.Round(v*10) / 10
}

func extractKMSRing(bomRef string) string {
	parts := strings.Split(strings.Trim(bomRef, "/"), "/")
	for i := 0; i < len(parts)-1; i++ {
		if parts[i] == "keyRings" {
			return parts[i+1]
		}
	}
	return "—"
}

func humanizeRotation(sec string) string {
	sec = strings.TrimSpace(sec)
	if sec == "" {
		return "none"
	}
	if strings.HasSuffix(sec, "s") {
		if n, err := strconv.Atoi(strings.TrimSuffix(sec, "s")); err == nil {
			if n%86400 == 0 {
				return fmt.Sprintf("%dd", n/86400)
			}
			if n%3600 == 0 {
				return fmt.Sprintf("%dh", n/3600)
			}
		}
	}
	return sec
}

func shortVersionLabel(bomRef, fallback string) string {
	parts := strings.Split(strings.Trim(bomRef, "/"), "/")
	if len(parts) >= 2 && parts[len(parts)-2] == "cryptoKeyVersions" {
		return "v" + parts[len(parts)-1]
	}
	return fallback
}

func shortDate(ts string) string {
	if len(ts) >= 10 {
		return ts[:10]
	}
	if ts == "" {
		return "—"
	}
	return ts
}

func shortServiceName(assetType string) string {
	switch assetType {
	case "storage.googleapis.com/Bucket":
		return "GCS Bucket"
	case "bigquery.googleapis.com/Dataset":
		return "BigQuery Dataset"
	case "sqladmin.googleapis.com/Instance":
		return "Cloud SQL"
	case "compute.googleapis.com/Disk":
		return "Compute Disk"
	case "container.googleapis.com/Cluster":
		return "GKE Cluster"
	case "secretmanager.googleapis.com/Secret":
		return "Secret Manager"
	case "artifactregistry.googleapis.com/Repository":
		return "Artifact Registry"
	case "logging.googleapis.com/LogBucket":
		return "Cloud Logging Bucket"
	case "pubsub.googleapis.com/Topic":
		return "Pub/Sub Topic"
	case "spanner.googleapis.com/Database":
		return "Cloud Spanner"
	case "run.googleapis.com/Service":
		return "Cloud Run"
	case "compute.googleapis.com/SslPolicy":
		return "Compute SSL Policy"
	case "compute.googleapis.com/SslCertificate":
		return "Compute SSL Cert"
	case "compute.googleapis.com/VpnTunnel":
		return "Cloud VPN"
	case "certificatemanager.googleapis.com/Certificate":
		return "Certificate Manager"
	case "privateca.googleapis.com/CertificateAuthority":
		return "Private CA"
	case "privateca.googleapis.com/Certificate":
		return "Private CA Cert"
	case "networksecurity.googleapis.com/ServerTlsPolicy":
		return "ServerTlsPolicy"
	case "networksecurity.googleapis.com/ClientTlsPolicy":
		return "ClientTlsPolicy"
	default:
		if assetType == "" {
			return "—"
		}
		return assetType
	}
}

func protocolDetail(c cdx.Component, assetType string) string {
	switch assetType {
	case "compute.googleapis.com/SslPolicy":
		prof := cbom.GetProperty(c, "gcp:tls:profile")
		pqKex := cbom.GetProperty(c, "gcp:tls:post-quantum-key-exchange")
		if pqKex != "" {
			prof += ", pqcKex=" + pqKex
		}
		if cbom.GetProperty(c, "gcp:tls:implicit-default") == "true" {
			return prof + " (implicit default)"
		}
		return prof
	case "sqladmin.googleapis.com/Instance":
		mode := cbom.GetProperty(c, "gcp:sql:ssl-mode")
		if cbom.GetProperty(c, "gcp:sql:mtls") == "true" {
			return mode + " (mTLS)"
		}
		return mode
	case "networksecurity.googleapis.com/ServerTlsPolicy":
		return fmt.Sprintf("allowOpen=%s, mTLS=%s", cbom.GetProperty(c, "gcp:tls:allow-open"), cbom.GetProperty(c, "gcp:tls:mtls"))
	case "networksecurity.googleapis.com/ClientTlsPolicy":
		if sni := cbom.GetProperty(c, "gcp:tls:sni"); sni != "" {
			return fmt.Sprintf("mTLS=%s, sni=%s", cbom.GetProperty(c, "gcp:tls:mtls"), sni)
		}
		return fmt.Sprintf("mTLS=%s", cbom.GetProperty(c, "gcp:tls:mtls"))
	case "compute.googleapis.com/VpnTunnel":
		if st := cbom.GetProperty(c, "gcp:vpn:status"); st != "" {
			return "status=" + st
		}
		return "IKE"
	default:
		return "—"
	}
}

func statusOrDefault(s string) string {
	if s == "" {
		return catalog.QuantumStatusUnknown
	}
	return s
}

func dashIfEmpty(s string) string {
	if strings.TrimSpace(s) == "" {
		return "—"
	}
	return s
}

func projectOrSource(c cdx.Component) string {
	if p := cbom.GetProperty(c, "gcp:project"); strings.TrimSpace(p) != "" {
		return p
	}
	return dashIfEmpty(cbom.GetProperty(c, cbom.PropSource))
}

func statusClass(s string) string {
	switch s {
	case catalog.QuantumStatusSafe:
		return "status-safe"
	case catalog.QuantumStatusVulnerable:
		return "status-vuln"
	case catalog.QuantumStatusWeak:
		return "status-weak"
	default:
		return "status-unk"
	}
}

func cnsa2Display(s string) (string, string) {
	switch s {
	case catalog.CNSA2StatusCompliant:
		return catalog.CNSA2StatusCompliant, "status-safe"
	case catalog.CNSA2StatusNonCompliant:
		return catalog.CNSA2StatusNonCompliant, "status-vuln"
	default:
		return "—", "status-unk"
	}
}

func severityClass(sev string) string {
	switch strings.ToUpper(sev) {
	case "CRITICAL", "HIGH":
		return "sev-high"
	case "MEDIUM":
		return "sev-med"
	default:
		return "sev-low"
	}
}
