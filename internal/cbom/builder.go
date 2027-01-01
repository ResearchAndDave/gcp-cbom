package cbom

import (
	"fmt"
	"io"
	"sort"
	"time"

	cdx "github.com/CycloneDX/cyclonedx-go"
	"github.com/ResearchAndDave/gcp-cbom/internal/catalog"
	"github.com/google/uuid"
)

const (
	CycloneDX16Schema = "http://cyclonedx.org/schema/bom-1.6.schema.json"

	PropQuantumStatus    = "gcp:cbom:quantum-status"
	PropCNSA2Status      = "gcp:cbom:cnsa2-status"
	PropAlgorithmFamily  = "gcp:cbom:algorithm-family"
	PropCertSerialNumber = "gcp:cert:serial-number"
	PropSource           = "gcp:cbom:source"
	PropAssetType        = "gcp:asset-type"
)

// Builder accumulates CycloneDX 1.6 cryptographic components and dependency edges
// with deterministic BOMRef deduplication and sorted serialization.
type Builder struct {
	components       map[string]cdx.Component
	stubRefs         map[string]bool
	unnamedComps     []cdx.Component
	deps             map[string]map[string]struct{}
	nowFunc          func() time.Time
	serialNumberFunc func() string
}

// NewBuilder constructs a fresh CBOM Builder.
func NewBuilder() *Builder {
	return &Builder{
		components: make(map[string]cdx.Component),
		stubRefs:   make(map[string]bool),
		deps:       make(map[string]map[string]struct{}),
		nowFunc:    func() time.Time { return time.Now().UTC() },
		serialNumberFunc: func() string {
			return "urn:uuid:" + uuid.NewString()
		},
	}
}

// EnsureAlgorithm registers a normalized cryptographic algorithm component if not already present
// and returns its canonical BOMRef.
func (b *Builder) EnsureAlgorithm(spec catalog.AlgorithmSpec) string {
	if spec.BomRef == "" {
		return ""
	}
	if _, exists := b.components[spec.BomRef]; exists && !b.stubRefs[spec.BomRef] {
		return spec.BomRef
	}

	algProps := &cdx.CryptoAlgorithmProperties{
		Primitive:              spec.Primitive,
		ParameterSetIdentifier: spec.ParameterSetIdentifier,
		Curve:                  spec.Curve,
		Mode:                   spec.Mode,
		Padding:                spec.Padding,
	}
	if len(spec.CryptoFunctions) > 0 {
		fns := append([]cdx.CryptoFunction(nil), spec.CryptoFunctions...)
		algProps.CryptoFunctions = &fns
	}
	if spec.ClassicalSecurityLevel > 0 {
		c := spec.ClassicalSecurityLevel
		algProps.ClassicalSecurityLevel = &c
	}
	q := spec.NistQuantumSecurityLevel
	algProps.NistQuantumSecurityLevel = &q

	var props []cdx.Property
	if spec.AlgorithmFamily != "" {
		props = append(props, cdx.Property{Name: PropAlgorithmFamily, Value: spec.AlgorithmFamily})
	}
	if spec.QuantumStatus != "" {
		props = append(props, cdx.Property{Name: PropQuantumStatus, Value: spec.QuantumStatus})
	}
	if spec.CNSA2Status != "" {
		props = append(props, cdx.Property{Name: PropCNSA2Status, Value: spec.CNSA2Status})
	}

	comp := cdx.Component{
		BOMRef: spec.BomRef,
		Type:   cdx.ComponentTypeCryptographicAsset,
		Name:   spec.Name,
		CryptoProperties: &cdx.CryptoProperties{
			AssetType:           cdx.CryptoAssetTypeAlgorithm,
			OID:                 spec.OID,
			AlgorithmProperties: algProps,
		},
	}
	if len(props) > 0 {
		comp.Properties = &props
	}

	b.UpsertComponent(comp)
	return spec.BomRef
}

// UpsertComponent inserts or updates a component. If BOMRef is empty, it is appended
// without key-based deduplication.
func (b *Builder) UpsertComponent(c cdx.Component) {
	if c.BOMRef == "" {
		b.unnamedComps = append(b.unnamedComps, c)
		return
	}
	if existing, exists := b.components[c.BOMRef]; exists && !b.stubRefs[c.BOMRef] {
		mergedProps := mergeProperties(existing.Properties, c.Properties)
		c.Properties = mergedProps
		c.CryptoProperties = mergeCryptoProperties(existing.CryptoProperties, c.CryptoProperties)
		if c.Description == "" {
			c.Description = existing.Description
		}
		if c.Version == "" {
			c.Version = existing.Version
		}
	}
	b.components[c.BOMRef] = c
	delete(b.stubRefs, c.BOMRef)
}

// EnsureStubComponent inserts a placeholder component only if BOMRef is not already registered.
// A subsequent UpsertComponent with the same BOMRef replaces the stub cleanly.
func (b *Builder) EnsureStubComponent(bomRef, name string, compType cdx.ComponentType, props []cdx.Property) {
	if bomRef == "" {
		return
	}
	if _, exists := b.components[bomRef]; exists {
		return
	}
	c := cdx.Component{
		BOMRef: bomRef,
		Type:   compType,
		Name:   name,
	}
	if len(props) > 0 {
		p := append([]cdx.Property(nil), props...)
		c.Properties = &p
	}
	b.components[bomRef] = c
	b.stubRefs[bomRef] = true
}

// AddDependency records a directed dependency edge fromRef -> toRef.
func (b *Builder) AddDependency(fromRef, toRef string) {
	if fromRef == "" || toRef == "" || fromRef == toRef {
		return
	}
	targets, ok := b.deps[fromRef]
	if !ok {
		targets = make(map[string]struct{})
		b.deps[fromRef] = targets
	}
	targets[toRef] = struct{}{}
}

// Build finalizes a deterministic CycloneDX 1.6 BOM.
func (b *Builder) Build(scope, toolVersion string) *cdx.BOM {
	if scope == "" {
		scope = "gcp-environment"
	}
	if toolVersion == "" {
		toolVersion = "dev"
	}

	refs := make([]string, 0, len(b.components))
	for ref := range b.components {
		refs = append(refs, ref)
	}
	sort.Strings(refs)

	comps := make([]cdx.Component, 0, len(refs)+len(b.unnamedComps))
	for _, ref := range refs {
		c := b.components[ref]
		sortProperties(c.Properties)
		comps = append(comps, c)
	}
	for _, c := range b.unnamedComps {
		sortProperties(c.Properties)
		comps = append(comps, c)
	}

	depRefs := make([]string, 0, len(b.deps))
	for ref := range b.deps {
		depRefs = append(depRefs, ref)
	}
	sort.Strings(depRefs)

	deps := make([]cdx.Dependency, 0, len(depRefs))
	for _, ref := range depRefs {
		targets := make([]string, 0, len(b.deps[ref]))
		for t := range b.deps[ref] {
			targets = append(targets, t)
		}
		sort.Strings(targets)
		tCopy := targets
		deps = append(deps, cdx.Dependency{
			Ref:          ref,
			Dependencies: &tCopy,
		})
	}

	toolComp := cdx.Component{
		Type:    cdx.ComponentTypeApplication,
		Name:    "gcp-cbom",
		Version: toolVersion,
	}
	scopeComp := cdx.Component{
		BOMRef: scope,
		Type:   cdx.ComponentTypePlatform,
		Name:   scope,
	}

	bom := &cdx.BOM{
		JSONSchema:   CycloneDX16Schema,
		BOMFormat:    cdx.BOMFormat,
		SpecVersion:  cdx.SpecVersion1_6,
		SerialNumber: b.serialNumberFunc(),
		Version:      1,
		Metadata: &cdx.Metadata{
			Timestamp: b.nowFunc().UTC().Format(time.RFC3339),
			Tools: &cdx.ToolsChoice{
				Components: &[]cdx.Component{toolComp},
			},
			Component: &scopeComp,
		},
		Components:   &comps,
		Dependencies: &deps,
	}
	return bom
}

// ResolveProjectIDs rewrites numeric "gcp:project" properties to human-readable
// project IDs using index (projectNumber -> projectID), preserving "gcp:project-number".
func (b *Builder) ResolveProjectIDs(index map[string]string) {
	if len(index) == 0 {
		return
	}
	for ref, comp := range b.components {
		proj := GetProperty(comp, "gcp:project")
		if proj == "" {
			continue
		}
		if resolved, ok := index[proj]; ok && resolved != "" && resolved != proj {
			SetProperty(&comp, "gcp:project-number", proj)
			SetProperty(&comp, "gcp:project", resolved)
			sortProperties(comp.Properties)
			b.components[ref] = comp
		}
	}
}

// EncodeJSON writes bom as formatted CycloneDX 1.6 JSON.
// It uses Encode directly instead of EncodeVersion because cyclonedx-go v0.12.0's
// SpecVersion converter omits ComponentTypeCryptographicAsset and downgrades it to "application".
func EncodeJSON(bom *cdx.BOM, w io.Writer) error {
	if bom == nil {
		return fmt.Errorf("cannot encode nil BOM")
	}
	out := *bom
	out.BOMFormat = cdx.BOMFormat
	out.SpecVersion = cdx.SpecVersion1_6
	if out.JSONSchema == "" {
		out.JSONSchema = CycloneDX16Schema
	}
	out.Components = sanitizeComponentsForCycloneDX16(bom.Components)
	enc := cdx.NewBOMEncoder(w, cdx.BOMFileFormatJSON).
		SetPretty(true).
		SetEscapeHTML(false)
	if err := enc.Encode(&out); err != nil {
		return fmt.Errorf("encode CycloneDX 1.6 JSON: %w", err)
	}
	return nil
}

// sanitizeComponentsForCycloneDX16 shallow-clones components and strips CycloneDX 1.7-only
// cryptoProperties fields into gcp:* properties so output strictly validates against bom-1.6.schema.json.
func sanitizeComponentsForCycloneDX16(in *[]cdx.Component) *[]cdx.Component {
	if in == nil {
		return nil
	}
	out := make([]cdx.Component, len(*in))
	copy(out, *in)
	for i := range out {
		cp := out[i].CryptoProperties
		if cp == nil {
			continue
		}
		needAlg := cp.AlgorithmProperties != nil && (cp.AlgorithmProperties.AlgorithmFamily != "" || cp.AlgorithmProperties.EllipticCurve != "")
		needCert := cp.CertificateProperties != nil && cp.CertificateProperties.SerialNumber != ""
		if !needAlg && !needCert {
			continue
		}
		cpCopy := *cp
		var propsCopy []cdx.Property
		if out[i].Properties != nil {
			propsCopy = append(propsCopy, *out[i].Properties...)
			out[i].Properties = &propsCopy
		}
		if needAlg {
			apCopy := *cpCopy.AlgorithmProperties
			if apCopy.AlgorithmFamily != "" {
				if GetProperty(out[i], PropAlgorithmFamily) == "" {
					SetProperty(&out[i], PropAlgorithmFamily, apCopy.AlgorithmFamily)
				}
				apCopy.AlgorithmFamily = ""
			}
			if apCopy.EllipticCurve != "" {
				if apCopy.Curve == "" {
					apCopy.Curve = apCopy.EllipticCurve
				}
				apCopy.EllipticCurve = ""
			}
			cpCopy.AlgorithmProperties = &apCopy
		}
		if needCert {
			certCopy := *cpCopy.CertificateProperties
			if certCopy.SerialNumber != "" {
				if GetProperty(out[i], PropCertSerialNumber) == "" {
					SetProperty(&out[i], PropCertSerialNumber, certCopy.SerialNumber)
				}
				certCopy.SerialNumber = ""
			}
			cpCopy.CertificateProperties = &certCopy
		}
		sortProperties(out[i].Properties)
		out[i].CryptoProperties = &cpCopy
	}
	return &out
}

// DecodeJSON reads a CycloneDX JSON document into a BOM struct.
func DecodeJSON(r io.Reader) (*cdx.BOM, error) {
	bom := cdx.NewBOM()
	if err := cdx.NewBOMDecoder(r, cdx.BOMFileFormatJSON).Decode(bom); err != nil {
		return nil, fmt.Errorf("decode CycloneDX JSON: %w", err)
	}
	return bom, nil
}

// GetProperty returns the value of a named property on a Component, or "".
func GetProperty(c cdx.Component, name string) string {
	if c.Properties == nil {
		return ""
	}
	for _, p := range *c.Properties {
		if p.Name == name {
			return p.Value
		}
	}
	return ""
}

// SetProperty sets or updates a property on a Component.
func SetProperty(c *cdx.Component, name, value string) {
	if c == nil || name == "" {
		return
	}
	if c.Properties == nil {
		props := []cdx.Property{{Name: name, Value: value}}
		c.Properties = &props
		return
	}
	for i := range *c.Properties {
		if (*c.Properties)[i].Name == name {
			(*c.Properties)[i].Value = value
			return
		}
	}
	*c.Properties = append(*c.Properties, cdx.Property{Name: name, Value: value})
}

func mergeProperties(a, b *[]cdx.Property) *[]cdx.Property {
	if a == nil && b == nil {
		return nil
	}
	seen := make(map[string]cdx.Property)
	qStatus := ""
	cnsa2Status := ""
	addAll := func(ps *[]cdx.Property) {
		if ps == nil {
			return
		}
		for _, p := range *ps {
			switch p.Name {
			case PropQuantumStatus:
				qStatus = catalog.WorstQuantumStatus(qStatus, p.Value)
			case PropCNSA2Status:
				cnsa2Status = catalog.WorstCNSA2Status(cnsa2Status, p.Value)
			default:
				seen[p.Name+"\x00"+p.Value] = p
			}
		}
	}
	addAll(a)
	addAll(b)
	out := make([]cdx.Property, 0, len(seen)+2)
	for _, p := range seen {
		out = append(out, p)
	}
	if qStatus != "" {
		out = append(out, cdx.Property{Name: PropQuantumStatus, Value: qStatus})
	}
	if cnsa2Status != "" {
		out = append(out, cdx.Property{Name: PropCNSA2Status, Value: cnsa2Status})
	}
	sortProperties(&out)
	return &out
}

func mergeCryptoProperties(existing, incoming *cdx.CryptoProperties) *cdx.CryptoProperties {
	if existing == nil {
		return incoming
	}
	if incoming == nil {
		return existing
	}
	merged := *incoming
	if merged.AssetType == "" {
		merged.AssetType = existing.AssetType
	}
	if merged.OID == "" {
		merged.OID = existing.OID
	}
	if merged.AlgorithmProperties != nil && existing.AlgorithmProperties != nil {
		ap := *merged.AlgorithmProperties
		ex := existing.AlgorithmProperties
		if ap.Primitive == "" {
			ap.Primitive = ex.Primitive
		}
		if ap.ParameterSetIdentifier == "" {
			ap.ParameterSetIdentifier = ex.ParameterSetIdentifier
		}
		if ap.AlgorithmFamily == "" {
			ap.AlgorithmFamily = ex.AlgorithmFamily
		}
		if ap.Curve == "" {
			ap.Curve = ex.Curve
		}
		if ap.Mode == "" {
			ap.Mode = ex.Mode
		}
		if ap.Padding == "" {
			ap.Padding = ex.Padding
		}
		if ap.CryptoFunctions == nil {
			ap.CryptoFunctions = ex.CryptoFunctions
		}
		if ap.ClassicalSecurityLevel == nil {
			ap.ClassicalSecurityLevel = ex.ClassicalSecurityLevel
		}
		if ap.NistQuantumSecurityLevel == nil {
			ap.NistQuantumSecurityLevel = ex.NistQuantumSecurityLevel
		}
		merged.AlgorithmProperties = &ap
	} else if merged.AlgorithmProperties == nil {
		merged.AlgorithmProperties = existing.AlgorithmProperties
	}
	if merged.CertificateProperties == nil {
		merged.CertificateProperties = existing.CertificateProperties
	}
	if merged.RelatedCryptoMaterialProperties == nil {
		merged.RelatedCryptoMaterialProperties = existing.RelatedCryptoMaterialProperties
	}
	if merged.ProtocolProperties == nil {
		merged.ProtocolProperties = existing.ProtocolProperties
	}
	return &merged
}

func sortProperties(ps *[]cdx.Property) {
	if ps == nil || len(*ps) <= 1 {
		return
	}
	sort.Slice(*ps, func(i, j int) bool {
		if (*ps)[i].Name != (*ps)[j].Name {
			return (*ps)[i].Name < (*ps)[j].Name
		}
		return (*ps)[i].Value < (*ps)[j].Value
	})
}
