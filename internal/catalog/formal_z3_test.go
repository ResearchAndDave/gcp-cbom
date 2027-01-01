package catalog

import (
	"bytes"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	cdx "github.com/CycloneDX/cyclonedx-go"
)

func requireZ3(t *testing.T) string {
	t.Helper()
	path, err := exec.LookPath("z3")
	if err != nil {
		if os.Getenv("REQUIRE_Z3") == "1" || os.Getenv("CI") == "true" {
			t.Fatalf("z3 SMT solver required (CI/REQUIRE_Z3=1) but not found in PATH: %v", err)
		}
		t.Skip("z3 SMT solver not installed in PATH; skipping formal SMT verification")
	}
	return path
}

func runZ3Script(t *testing.T, z3Path, smt string) []string {
	t.Helper()
	cmd := exec.Command(z3Path, "-in")
	cmd.Stdin = strings.NewReader(smt)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		t.Fatalf("z3 execution failed: %v\nstderr:\n%s\nstdout:\n%s", err, stderr.String(), stdout.String())
	}
	var results []string
	for _, line := range strings.Split(strings.TrimSpace(stdout.String()), "\n") {
		line = strings.TrimSpace(line)
		if line != "" {
			results = append(results, line)
		}
	}
	return results
}

func TestFormalZ3PolicyProofs(t *testing.T) {
	z3Path := requireZ3(t)

	raw, err := os.ReadFile(filepath.Join("..", "..", "formal", "policy.smt2"))
	if err != nil {
		t.Fatalf("read formal/policy.smt2: %v", err)
	}
	results := runZ3Script(t, z3Path, string(raw))
	if len(results) != 6 {
		t.Fatalf("expected 6 check-sat outcomes from formal/policy.smt2, got %d: %v", len(results), results)
	}
	for i, res := range results {
		if res != "unsat" {
			t.Fatalf("theorem %d returned %q (expected unsat)", i+1, res)
		}
	}
}

func TestFormalZ3LiveCatalogSoundness(t *testing.T) {
	z3Path := requireZ3(t)

	var smt strings.Builder
	smt.WriteString("(set-logic ALL)\n")
	fmt.Fprintf(&smt, "(define-fun q-valid ((q String)) Bool (or (= q %q) (= q %q) (= q %q) (= q %q)))\n",
		QuantumStatusSafe, QuantumStatusVulnerable, QuantumStatusWeak, QuantumStatusUnknown)
	fmt.Fprintf(&smt, "(define-fun c-valid ((c String)) Bool (or (= c %q) (= c %q) (= c %q)))\n",
		CNSA2StatusCompliant, CNSA2StatusNonCompliant, CNSA2StatusUnknown)
	fmt.Fprintf(&smt, "(define-fun invariant-sound ((q String) (c String) (asym Bool) (weakHint Bool) (nist Int)) Bool\n")
	fmt.Fprintf(&smt, "  (and (q-valid q) (c-valid c)\n")
	fmt.Fprintf(&smt, "       (=> (= c %q) (= q %q))\n", CNSA2StatusCompliant, QuantumStatusSafe)
	fmt.Fprintf(&smt, "       (=> weakHint (and (= q %q) (= c %q)))\n", QuantumStatusWeak, CNSA2StatusNonCompliant)
	fmt.Fprintf(&smt, "       (=> (and asym (not weakHint) (= nist 0)) (and (= q %q) (= c %q)))))\n", QuantumStatusVulnerable, CNSA2StatusNonCompliant)

	keys := make([]string, 0, len(kmsAlgorithmTable))
	for k := range kmsAlgorithmTable {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	var labels []string
	for _, k := range keys {
		spec := kmsAlgorithmTable[k]
		if spec.Primitive == "" && spec.QuantumStatus == QuantumStatusUnknown {
			continue
		}
		asym := spec.Primitive == cdx.CryptoPrimitiveSignature ||
			spec.Primitive == cdx.CryptoPrimitiveKeyAgree ||
			spec.Primitive == cdx.CryptoPrimitivePKE
		if spec.NistQuantumSecurityLevel > 0 {
			asym = false
		}
		weakHint := spec.QuantumStatus == QuantumStatusWeak

		// Prove invariant holds for both the table spec and dynamic ClassifyCryptoComponent fallback.
		comp := cdx.Component{
			BOMRef: spec.BomRef,
			Type:   cdx.ComponentTypeCryptographicAsset,
			Name:   spec.Name,
			CryptoProperties: &cdx.CryptoProperties{
				AssetType: cdx.CryptoAssetTypeAlgorithm,
				OID:       spec.OID,
				AlgorithmProperties: &cdx.CryptoAlgorithmProperties{
					Primitive:              spec.Primitive,
					AlgorithmFamily:        spec.AlgorithmFamily,
					ParameterSetIdentifier: spec.ParameterSetIdentifier,
					Curve:                  spec.Curve,
					Mode:                   spec.Mode,
					Padding:                spec.Padding,
				},
			},
		}
		if spec.ClassicalSecurityLevel > 0 {
			v := spec.ClassicalSecurityLevel
			comp.CryptoProperties.AlgorithmProperties.ClassicalSecurityLevel = &v
		}
		if spec.NistQuantumSecurityLevel > 0 {
			v := spec.NistQuantumSecurityLevel
			comp.CryptoProperties.AlgorithmProperties.NistQuantumSecurityLevel = &v
		}
		qDyn, cDyn := ClassifyCryptoComponent(comp)

		fmt.Fprintf(&smt, "(push)\n(assert (not (and (invariant-sound %q %q %t %t %d) (invariant-sound %q %q %t %t %d))))\n(check-sat)\n(pop)\n",
			spec.QuantumStatus, spec.CNSA2Status, asym, weakHint, spec.NistQuantumSecurityLevel,
			qDyn, cDyn, asym, weakHint, spec.NistQuantumSecurityLevel)
		labels = append(labels, fmt.Sprintf("kms[%s](spec=(%s,%s),dyn=(%s,%s))", k, spec.QuantumStatus, spec.CNSA2Status, qDyn, cDyn))
	}

	// Verify representative TLS cipher suites under classical TLS vs PQC-hybrid TLS 1.3
	suiteNames := make([]string, 0, len(knownCipherSuites))
	for n := range knownCipherSuites {
		suiteNames = append(suiteNames, n)
	}
	sort.Strings(suiteNames)
	for _, name := range suiteNames {
		cs := knownCipherSuites[name]
		classicalComp := cdx.Component{
			BOMRef: "tls:" + name,
			Type:   cdx.ComponentTypeCryptographicAsset,
			Name:   name,
			CryptoProperties: &cdx.CryptoProperties{
				AssetType: cdx.CryptoAssetTypeProtocol,
				ProtocolProperties: &cdx.CryptoProtocolProperties{
					Type:    cdx.CryptoProtocolTypeTLS,
					Version: "1.2",
					CipherSuites: &[]cdx.CipherSuite{{
						Name: cs.Name,
					}},
				},
			},
		}
		qc, cc := ClassifyCryptoComponent(classicalComp)
		fmt.Fprintf(&smt, "(push)\n(assert (not (invariant-sound %q %q %t %t 0)))\n(check-sat)\n(pop)\n",
			qc, cc, !cs.LegacyCBC, cs.LegacyCBC)
		labels = append(labels, fmt.Sprintf("tls[%s](dyn=(%s,%s))", name, qc, cc))
	}

	results := runZ3Script(t, z3Path, smt.String())
	if len(results) != len(labels) {
		t.Fatalf("expected %d Z3 check-sat results, got %d", len(labels), len(results))
	}
	for i, res := range results {
		if res != "unsat" {
			t.Fatalf("live catalog entry check #%d (%s) returned %q (expected unsat)", i+1, labels[i], res)
		}
	}
}
