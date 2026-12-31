package report

import (
	"fmt"
	"io"
	"sort"
	"strconv"
	"strings"

	cdx "github.com/CycloneDX/cyclonedx-go"
	"github.com/ResearchAndDave/gcp-cbom/internal/catalog"
	"github.com/ResearchAndDave/gcp-cbom/internal/cbom"
	"github.com/ResearchAndDave/gcp-cbom/internal/source"
)

// Finding highlights a specific cryptographic risk or migration target discovered in a CBOM.
type Finding struct {
	Severity string
	Category string
	Project  string
	Resource string
	Detail   string
}

// ProjectSummary aggregates cryptographic posture and findings for a single GCP project.
type ProjectSummary struct {
	Project           string
	CryptoAssets      int
	LinkedResources   int
	QuantumSafe       int
	QuantumVulnerable int
	WeakOrDeprecated  int
	Findings          int
}

// Summary aggregates component counts, PQC readiness status, per-project breakdowns,
// and actionable findings from a CBOM.
type Summary struct {
	Scope             string
	ScanStats         *source.FetchStats
	TotalComponents   int
	Algorithms        int
	KeyMaterials      int
	Certificates      int
	Protocols         int
	LinkedResources   int
	QuantumSafe       int
	QuantumVulnerable int
	WeakOrDeprecated  int
	UnknownStatus     int
	CNSA2Compliant    int
	CNSA2NonCompliant int
	CNSA2Unknown      int
	ByProject         []ProjectSummary
	Findings          []Finding
}

// HasWeakOrDeprecated returns true if any weak/deprecated assets or findings were observed.
func (s Summary) HasWeakOrDeprecated() bool {
	if s.WeakOrDeprecated > 0 {
		return true
	}
	for _, f := range s.Findings {
		if f.Severity == "HIGH" || f.Severity == "CRITICAL" {
			return true
		}
	}
	return false
}

// HasVulnerableOrWeak returns true if any quantum-vulnerable or weak/deprecated assets exist.
func (s Summary) HasVulnerableOrWeak() bool {
	return s.HasWeakOrDeprecated() || s.QuantumVulnerable > 0
}

// HasNonCNSA2 returns true if any active assets are non-compliant with NSA CNSA 2.0 or weak/quantum-vulnerable.
func (s Summary) HasNonCNSA2() bool {
	return s.CNSA2NonCompliant > 0 || s.HasVulnerableOrWeak()
}

// Summarize inspects a CycloneDX CBOM and produces a Summary with PQC counts and findings.
func Summarize(bom *cdx.BOM) Summary {
	var s Summary
	if bom == nil {
		return s
	}
	if bom.Metadata != nil && bom.Metadata.Component != nil {
		s.Scope = bom.Metadata.Component.Name
	}

	reverseDeps := buildReverseDeps(bom)
	projMap := make(map[string]*ProjectSummary)
	ensureProj := func(proj string) *ProjectSummary {
		if proj == "" {
			return nil
		}
		ps, ok := projMap[proj]
		if !ok {
			ps = &ProjectSummary{Project: proj}
			projMap[proj] = ps
		}
		return ps
	}

	if bom.Components != nil {
		s.TotalComponents = len(*bom.Components)
		for _, c := range *bom.Components {
			proj := cbom.GetProperty(c, "gcp:project")
			ps := ensureProj(proj)

			if c.CryptoProperties == nil {
				s.LinkedResources++
				if ps != nil {
					ps.LinkedResources++
				}
				if cbom.GetProperty(c, "gcp:tls:uses-implicit-default") == "true" {
					s.Findings = append(s.Findings, Finding{
						Severity: "HIGH",
						Category: "TLS Default Fallback",
						Project:  proj,
						Resource: c.BOMRef,
						Detail:   "Load balancer proxy has no SslPolicy attached; GCP defaults to COMPATIBLE / TLS 1.0",
					})
					if ps != nil {
						ps.Findings++
					}
				}
				continue
			}

			switch c.CryptoProperties.AssetType {
			case cdx.CryptoAssetTypeAlgorithm:
				s.Algorithms++
			case cdx.CryptoAssetTypeRelatedCryptoMaterial:
				s.KeyMaterials++
			case cdx.CryptoAssetTypeCertificate:
				s.Certificates++
			case cdx.CryptoAssetTypeProtocol:
				s.Protocols++
			}

			isDestroyed := c.CryptoProperties.RelatedCryptoMaterialProperties != nil &&
				c.CryptoProperties.RelatedCryptoMaterialProperties.State == cdx.CryptoKeyStateDestroyed

			qStatus := cbom.GetProperty(c, cbom.PropQuantumStatus)
			if !isDestroyed {
				if ps != nil {
					ps.CryptoAssets++
				}
				switch qStatus {
				case catalog.QuantumStatusSafe:
					s.QuantumSafe++
					if ps != nil {
						ps.QuantumSafe++
					}
				case catalog.QuantumStatusVulnerable:
					s.QuantumVulnerable++
					if ps != nil {
						ps.QuantumVulnerable++
					}
				case catalog.QuantumStatusWeak:
					s.WeakOrDeprecated++
					if ps != nil {
						ps.WeakOrDeprecated++
					}
				default:
					s.UnknownStatus++
				}

				switch cbom.GetProperty(c, cbom.PropCNSA2Status) {
				case catalog.CNSA2StatusCompliant:
					s.CNSA2Compliant++
				case catalog.CNSA2StatusNonCompliant:
					s.CNSA2NonCompliant++
				default:
					s.CNSA2Unknown++
				}
			}

			compFindings := componentFindings(c, proj, qStatus, isDestroyed, reverseDeps)
			if ps != nil {
				ps.Findings += len(compFindings)
			}
			s.Findings = append(s.Findings, compFindings...)
		}
	}

	if len(projMap) > 0 {
		s.ByProject = make([]ProjectSummary, 0, len(projMap))
		for _, ps := range projMap {
			s.ByProject = append(s.ByProject, *ps)
		}
		sort.Slice(s.ByProject, func(i, j int) bool {
			return s.ByProject[i].Project < s.ByProject[j].Project
		})
	}

	sort.Slice(s.Findings, func(i, j int) bool {
		if severityRank(s.Findings[i].Severity) != severityRank(s.Findings[j].Severity) {
			return severityRank(s.Findings[i].Severity) > severityRank(s.Findings[j].Severity)
		}
		if s.Findings[i].Category != s.Findings[j].Category {
			return s.Findings[i].Category < s.Findings[j].Category
		}
		return s.Findings[i].Resource < s.Findings[j].Resource
	})

	return s
}

func componentFindings(c cdx.Component, proj, qStatus string, isDestroyed bool, reverseDeps map[string][]string) []Finding {
	var out []Finding
	assetType := cbom.GetProperty(c, cbom.PropAssetType)

	// Implicit, weak, or unenforced TLS / IKE policies
	if c.CryptoProperties.AssetType == cdx.CryptoAssetTypeProtocol && c.CryptoProperties.ProtocolProperties != nil {
		pp := c.CryptoProperties.ProtocolProperties
		if pp.Type == cdx.CryptoProtocolTypeTLS && qStatus == catalog.QuantumStatusWeak {
			switch assetType {
			case "sqladmin.googleapis.com/Instance":
				if cbom.GetProperty(c, "gcp:sql:tls-enforced") == "false" {
					out = append(out, Finding{
						Severity: "HIGH",
						Category: "Unenforced Cloud SQL TLS",
						Project:  proj,
						Resource: c.BOMRef,
						Detail:   fmt.Sprintf("Cloud SQL instance allows unencrypted connections (sslMode=%s)", cbom.GetProperty(c, "gcp:sql:ssl-mode")),
					})
				}
			case "networksecurity.googleapis.com/ServerTlsPolicy":
				if cbom.GetProperty(c, "gcp:tls:allow-open") == "true" {
					out = append(out, Finding{
						Severity: "HIGH",
						Category: "Permissive ServerTlsPolicy",
						Project:  proj,
						Resource: c.BOMRef,
						Detail:   "Network Security ServerTlsPolicy sets allowOpen=true, permitting plaintext fallback",
					})
				}
			default:
				if cbom.GetProperty(c, "gcp:tls:implicit-default") != "true" {
					out = append(out, Finding{
						Severity: "HIGH",
						Category: "Weak TLS Policy",
						Project:  proj,
						Resource: c.BOMRef,
						Detail: fmt.Sprintf("SslPolicy profile=%s minTLS=%s permits TLS < 1.2 or legacy CBC suites",
							cbom.GetProperty(c, "gcp:tls:profile"), pp.Version),
					})
				}
			}
		}
		if pp.Type == cdx.CryptoProtocolTypeTLS && assetType == "compute.googleapis.com/SslPolicy" && cbom.GetProperty(c, "gcp:tls:implicit-default") != "true" {
			if cbom.GetProperty(c, "gcp:tls:post-quantum-key-exchange") == "DEFERRED" {
				out = append(out, Finding{
					Severity: "HIGH",
					Category: "PQC Key Exchange Deferred",
					Project:  proj,
					Resource: c.BOMRef,
					Detail:   "SslPolicy explicitly sets postQuantumKeyExchange=DEFERRED, disabling X25519MLKEM768 hybrid PQC key exchange (NSA PP-26-4956 Action #2)",
				})
			}
			if qStatus == catalog.QuantumStatusVulnerable && pp.Version == "1.2" {
				out = append(out, Finding{
					Severity: "MEDIUM",
					Category: "TLS 1.3 Not Enforced",
					Project:  proj,
					Resource: c.BOMRef,
					Detail: fmt.Sprintf("SslPolicy profile=%s permits classical TLS 1.2 fallback (minTLS=%s); NSA PP-26-4956 advises migrating TLS services to TLS 1.3 with PQC key exchange",
						cbom.GetProperty(c, "gcp:tls:profile"), pp.Version),
				})
			}
		}
		if pp.Type == cdx.CryptoProtocolTypeIKE && pp.Version == "1" {
			out = append(out, Finding{
				Severity: "HIGH",
				Category: "Legacy VPN IKEv1",
				Project:  proj,
				Resource: c.BOMRef,
				Detail:   "Cloud VPN tunnel uses deprecated IKEv1; migrate to IKEv2",
			})
		}
	}

	// Certificate expiration & weak/vulnerable crypto
	if c.CryptoProperties.AssetType == cdx.CryptoAssetTypeCertificate {
		if cbom.GetProperty(c, "gcp:cert:expired") == "true" {
			out = append(out, Finding{
				Severity: "CRITICAL",
				Category: "Expired Certificate",
				Project:  proj,
				Resource: c.BOMRef,
				Detail:   "X.509 certificate has expired",
			})
		} else if daysStr := cbom.GetProperty(c, "gcp:cert:days-until-expiry"); daysStr != "" {
			if days, err := strconv.Atoi(daysStr); err == nil && days >= 0 && days <= 30 {
				out = append(out, Finding{
					Severity: "MEDIUM",
					Category: "Expiring Certificate",
					Project:  proj,
					Resource: c.BOMRef,
					Detail:   fmt.Sprintf("X.509 certificate expires in %d days", days),
				})
			}
		}
		if qStatus == catalog.QuantumStatusWeak {
			out = append(out, Finding{
				Severity: "HIGH",
				Category: "Weak Certificate Crypto",
				Project:  proj,
				Resource: c.BOMRef,
				Detail:   "Certificate uses weak signature or short public key (e.g. SHA-1 / MD5 / RSA < 2048)",
			})
		} else if qStatus == catalog.QuantumStatusVulnerable {
			if assetType == "privateca.googleapis.com/CertificateAuthority" {
				out = append(out, Finding{
					Severity: "MEDIUM",
					Category: "PQC CA Migration",
					Project:  proj,
					Resource: c.BOMRef,
					Detail:   "Private CA uses quantum-vulnerable classical cryptography; plan PQC-ready CA and root-of-trust migration (NSA PP-26-4956 Action #3)",
				})
			} else {
				out = append(out, Finding{
					Severity: "LOW",
					Category: "PQC Certificate Migration",
					Project:  proj,
					Resource: c.BOMRef,
					Detail:   "X.509 certificate uses quantum-vulnerable classical signature or public key (NSA PP-26-4956 Action #4)",
				})
			}
		}
	}

	// Active Cloud KMS key version with weak, quantum-vulnerable, or non-CNSA-2.0 algorithm
	if assetType == "cloudkms.googleapis.com/CryptoKeyVersion" && !isDestroyed {
		alg := cbom.GetProperty(c, "gcp:kms:algorithm")
		dependents := len(reverseDeps[c.BOMRef])
		switch qStatus {
		case catalog.QuantumStatusWeak:
			out = append(out, Finding{
				Severity: "HIGH",
				Category: "Weak KMS Key",
				Project:  proj,
				Resource: c.BOMRef,
				Detail:   fmt.Sprintf("Active KMS version uses weak algorithm %s (%d dependent references)", alg, dependents),
			})
		case catalog.QuantumStatusVulnerable:
			out = append(out, Finding{
				Severity: "MEDIUM",
				Category: "PQC Migration Candidate",
				Project:  proj,
				Resource: c.BOMRef,
				Detail:   fmt.Sprintf("Active KMS version uses quantum-vulnerable algorithm %s (%d dependent references)", alg, dependents),
			})
		case catalog.QuantumStatusSafe:
			if cbom.GetProperty(c, cbom.PropCNSA2Status) == catalog.CNSA2StatusNonCompliant {
				out = append(out, Finding{
					Severity: "LOW",
					Category: "CNSA 2.0 Parameter Gap",
					Project:  proj,
					Resource: c.BOMRef,
					Detail:   fmt.Sprintf("Active KMS version uses %s (quantum-safe, but below NSA CNSA 2.0 requirements: AES-256 / SHA-384+ / ML-KEM-1024 / ML-DSA-87)", alg),
				})
			}
		}
	}

	return out
}

func buildReverseDeps(bom *cdx.BOM) map[string][]string {
	rev := make(map[string][]string)
	if bom.Dependencies == nil {
		return rev
	}
	for _, d := range *bom.Dependencies {
		if d.Dependencies == nil {
			continue
		}
		for _, target := range *d.Dependencies {
			rev[target] = append(rev[target], d.Ref)
		}
	}
	return rev
}

func severityRank(sev string) int {
	switch strings.ToUpper(sev) {
	case "CRITICAL":
		return 4
	case "HIGH":
		return 3
	case "MEDIUM":
		return 2
	case "LOW":
		return 1
	default:
		return 0
	}
}

// FormatText writes a human-readable CBOM & PQC risk summary to w.
func FormatText(s Summary, w io.Writer) {
	scope := s.Scope
	if scope == "" {
		scope = "(unspecified)"
	}
	fmt.Fprintf(w, "GCP CBOM Summary (%s)\n", scope)
	fmt.Fprintln(w, strings.Repeat("=", 60))
	if s.ScanStats != nil && s.ScanStats.Scanned > 0 {
		if s.ScanStats.Files > 0 {
			fmt.Fprintf(w, "Assets scanned:        %d across %d file(s) (kept: %d, filtered non-CMEK: %d)\n",
				s.ScanStats.Scanned, s.ScanStats.Files, s.ScanStats.Kept, s.ScanStats.Filtered)
		} else {
			fmt.Fprintf(w, "Assets scanned:        %d (kept: %d, filtered non-CMEK: %d)\n",
				s.ScanStats.Scanned, s.ScanStats.Kept, s.ScanStats.Filtered)
		}
	}
	fmt.Fprintf(w, "Total components:      %d\n", s.TotalComponents)
	fmt.Fprintf(w, "  Algorithms:          %d\n", s.Algorithms)
	fmt.Fprintf(w, "  Keys / Material:     %d\n", s.KeyMaterials)
	fmt.Fprintf(w, "  Certificates:        %d\n", s.Certificates)
	fmt.Fprintf(w, "  Protocols:           %d\n", s.Protocols)
	fmt.Fprintf(w, "  Linked GCP assets:   %d\n", s.LinkedResources)
	fmt.Fprintln(w, "")
	fmt.Fprintln(w, "Active Cryptographic Asset Posture:")
	fmt.Fprintf(w, "  quantum-safe:        %d\n", s.QuantumSafe)
	fmt.Fprintf(w, "  quantum-vulnerable:  %d\n", s.QuantumVulnerable)
	fmt.Fprintf(w, "  weak-or-deprecated:  %d\n", s.WeakOrDeprecated)
	fmt.Fprintf(w, "  unknown:             %d\n", s.UnknownStatus)
	fmt.Fprintln(w, "")
	fmt.Fprintln(w, "CNSA 2.0 Readiness (NSA PP-26-4956):")
	fmt.Fprintf(w, "  compliant:           %d\n", s.CNSA2Compliant)
	fmt.Fprintf(w, "  non-compliant:       %d\n", s.CNSA2NonCompliant)
	fmt.Fprintf(w, "  unknown:             %d\n", s.CNSA2Unknown)

	if len(s.ByProject) > 0 {
		fmt.Fprintln(w, "")
		fmt.Fprintln(w, "Breakdown by GCP Project:")
		fmt.Fprintf(w, "  %-28s %6s %6s %6s %6s %6s %8s\n",
			"PROJECT", "CRYPTO", "SAFE", "VULN", "WEAK", "CMEK+", "FINDINGS")
		for _, p := range s.ByProject {
			fmt.Fprintf(w, "  %-28s %6d %6d %6d %6d %6d %8d\n",
				p.Project, p.CryptoAssets, p.QuantumSafe, p.QuantumVulnerable, p.WeakOrDeprecated, p.LinkedResources, p.Findings)
		}
	}

	fmt.Fprintln(w, "")
	if len(s.Findings) == 0 {
		fmt.Fprintln(w, "Findings: none")
		return
	}
	fmt.Fprintf(w, "Findings (%d):\n", len(s.Findings))
	for _, f := range s.Findings {
		if f.Project != "" {
			fmt.Fprintf(w, "  [%s] %s: %s\n         project:  %s\n         resource: %s\n",
				f.Severity, f.Category, f.Detail, f.Project, f.Resource)
		} else {
			fmt.Fprintf(w, "  [%s] %s: %s\n         resource: %s\n",
				f.Severity, f.Category, f.Detail, f.Resource)
		}
	}
}
