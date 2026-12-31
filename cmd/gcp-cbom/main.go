package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	cdx "github.com/CycloneDX/cyclonedx-go"
	"github.com/ResearchAndDave/gcp-cbom/internal/cbom"
	"github.com/ResearchAndDave/gcp-cbom/internal/collectors"
	"github.com/ResearchAndDave/gcp-cbom/internal/report"
	"github.com/ResearchAndDave/gcp-cbom/internal/source"
)

var version = "0.2.0-org"

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		printUsage(stderr)
		return 1
	}

	switch args[0] {
	case "scan":
		return runScan(args[1:], stdout, stderr)
	case "summary":
		return runSummary(args[1:], stdout, stderr)
	case "report":
		return runReport(args[1:], stdout, stderr)
	case "merge":
		return runMerge(args[1:], stdout, stderr)
	case "version", "--version", "-v":
		fmt.Fprintf(stdout, "gcp-cbom %s\n", version)
		return 0
	case "help", "-h", "--help":
		printUsage(stdout)
		return 0
	default:
		fmt.Fprintf(stderr, "unknown subcommand %q\n\n", args[0])
		printUsage(stderr)
		return 1
	}
}

func printUsage(w io.Writer) {
	fmt.Fprintln(w, `gcp-cbom - Generate CycloneDX 1.6 CBOMs for Google Cloud environments

Usage:
  gcp-cbom scan    --scope <gcp-scope> | --input <path|dir|glob|gs://...> [flags]
  gcp-cbom summary --input <cbom.json>
  gcp-cbom report  --input <cbom.json> [-o <report.html>] [--title <title>]
  gcp-cbom merge   -o <merged.json> <cbom1.json> <cbom2.json> [...]
  gcp-cbom version

Examples:
  gcp-cbom scan --scope organizations/123456 --quota-project my-quota-proj -o org-cbom.json --html org-report.html --summary
  gcp-cbom scan --scope organizations/123456 --export-gcs gs://my-bucket/cai-tmp --cleanup-export -o org-cbom.json --summary
  gcp-cbom scan --input gs://my-bucket/cai-export/assets -o org-cbom.json --summary
  gcp-cbom report --input org-cbom.json -o org-report.html
  gcp-cbom merge -o full-cbom.json gcp-cbom.json workload-cbom.json`)
}

func runScan(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("scan", flag.ContinueOnError)
	fs.SetOutput(stderr)

	scope := fs.String("scope", "", "GCP scope (projects/<id>, folders/<id>, or organizations/<id>)")
	inputPath := fs.String("input", "", "Offline CAI export (file, .gz, dir, glob, comma-list, '-', or gs://bucket/prefix)")
	outputPath := fs.String("o", "-", "Output CycloneDX 1.6 JSON path ('-' for stdout)")
	outputLong := fs.String("output", "", "Output CycloneDX 1.6 JSON path ('-' for stdout)")
	collectorsFlag := fs.String("collectors", "", "Comma-separated collectors (kms,pki,tls,sql,vpn,cmek); default all")
	quotaProject := fs.String("quota-project", "", "Billing/quota project for live CAI & GCS API calls (fallback: GOOGLE_CLOUD_QUOTA_PROJECT)")
	exportGCS := fs.String("export-gcs", "", "Use async CAI ExportAssets to gs://bucket[/prefix] instead of synchronous ListAssets (requires --scope)")
	cleanupExport := fs.Bool("cleanup-export", false, "Delete temporary GCS objects created by --export-gcs after ingestion")
	timeout := fs.Duration("timeout", 15*time.Minute, "Timeout for asset fetch / ExportAssets operation")
	htmlPath := fs.String("html", "", "Optional path to write a self-contained Tufte HTML report")
	title := fs.String("title", "", "Optional report title when --html is set")
	showSummary := fs.Bool("summary", false, "Print human-readable PQC risk summary")
	failOn := fs.String("fail-on", "", "Exit with code 2 if findings/assets match: weak | vulnerable | cnsa2")

	if err := fs.Parse(args); err != nil {
		return 1
	}
	if *outputLong != "" {
		*outputPath = *outputLong
	}
	if *htmlPath == "-" && (*outputPath == "" || *outputPath == "-") {
		fmt.Fprintln(stderr, "error: --html '-' cannot be combined with CBOM JSON output on stdout; specify -o <file> or --html <file>")
		return 1
	}

	if (*scope == "" && *inputPath == "") || (*scope != "" && *inputPath != "") {
		fmt.Fprintln(stderr, "error: specify exactly one of --scope or --input")
		return 1
	}
	if *exportGCS != "" {
		if *scope == "" {
			fmt.Fprintln(stderr, "error: --export-gcs requires --scope")
			return 1
		}
		if _, _, ok := source.ParseGCSURI(*exportGCS); !ok {
			fmt.Fprintf(stderr, "error: invalid --export-gcs URI %q (expected gs://bucket[/prefix])\n", *exportGCS)
			return 1
		}
	}
	if *cleanupExport && *exportGCS == "" {
		fmt.Fprintln(stderr, "error: --cleanup-export requires --export-gcs")
		return 1
	}

	var colNames []string
	if *collectorsFlag != "" {
		colNames = strings.Split(*collectorsFlag, ",")
	}
	selectedCols, err := collectors.SelectCollectors(colNames)
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}

	var src source.AssetSource
	scopeLabel := *scope
	switch {
	case *inputPath != "":
		if strings.HasPrefix(strings.TrimSpace(*inputPath), "gs://") {
			src = source.NewGCSSource(*inputPath, *quotaProject)
		} else {
			src = source.NewNDJSONFileSource(*inputPath)
		}
		if scopeLabel == "" {
			scopeLabel = "offline:" + *inputPath
		}
	case *exportGCS != "":
		src = source.NewCAIExportSource(*scope, *exportGCS, *quotaProject, *cleanupExport, stderr)
	default:
		src = source.NewCAISource(*scope, *quotaProject)
	}

	ctx, cancel := context.WithTimeout(context.Background(), *timeout)
	defer cancel()

	fetchOpts := source.FetchOptions{
		AssetTypes: collectors.RequiredAssetTypes(selectedCols),
		Filter:     collectors.FilterAndTrim(selectedCols),
	}
	assets, stats, err := src.Fetch(ctx, fetchOpts)
	if err != nil {
		fmt.Fprintf(stderr, "error fetching assets: %v\n", err)
		return 1
	}

	builder := cbom.NewBuilder()
	for _, col := range selectedCols {
		if err := col.Collect(assets, builder); err != nil {
			fmt.Fprintf(stderr, "error in collector %s: %v\n", col.Name(), err)
			return 1
		}
	}
	builder.ResolveProjectIDs(source.BuildProjectIndex(assets))

	bom := builder.Build(scopeLabel, version)
	if err := writeBOM(bom, *outputPath, stdout); err != nil {
		fmt.Fprintf(stderr, "error writing CBOM: %v\n", err)
		return 1
	}

	sum := report.Summarize(bom)
	sum.ScanStats = &stats
	if *htmlPath != "" {
		if err := writeHTML(bom, sum, *title, *htmlPath, stdout); err != nil {
			fmt.Fprintf(stderr, "error writing HTML report: %v\n", err)
			return 1
		}
	}
	if *showSummary {
		summaryOut := stdout
		if *outputPath == "-" || *outputPath == "" {
			summaryOut = stderr
		}
		report.FormatText(sum, summaryOut)
	}

	return evaluateGate(sum, *failOn, stderr)
}

func runReport(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("report", flag.ContinueOnError)
	fs.SetOutput(stderr)

	inputPath := fs.String("input", "", "Path to CycloneDX CBOM JSON file (or '-' for stdin)")
	outputPath := fs.String("o", "-", "Output Tufte HTML report path ('-' for stdout)")
	outputLong := fs.String("output", "", "Output Tufte HTML report path ('-' for stdout)")
	title := fs.String("title", "", "Optional HTML report title")

	if err := fs.Parse(args); err != nil {
		return 1
	}
	if *outputLong != "" {
		*outputPath = *outputLong
	}
	if *inputPath == "" {
		if fs.NArg() > 0 {
			*inputPath = fs.Arg(0)
		} else {
			fmt.Fprintln(stderr, "error: --input is required")
			return 1
		}
	}

	bom, err := readBOM(*inputPath, os.Stdin)
	if err != nil {
		fmt.Fprintf(stderr, "error reading CBOM: %v\n", err)
		return 1
	}
	sum := report.Summarize(bom)
	if err := writeHTML(bom, sum, *title, *outputPath, stdout); err != nil {
		fmt.Fprintf(stderr, "error writing HTML report: %v\n", err)
		return 1
	}
	return 0
}

func runSummary(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("summary", flag.ContinueOnError)
	fs.SetOutput(stderr)

	inputPath := fs.String("input", "", "Path to CycloneDX CBOM JSON file (or '-' for stdin)")
	failOn := fs.String("fail-on", "", "Exit with code 2 if findings/assets match: weak | vulnerable | cnsa2")

	if err := fs.Parse(args); err != nil {
		return 1
	}
	if *inputPath == "" {
		if fs.NArg() > 0 {
			*inputPath = fs.Arg(0)
		} else {
			fmt.Fprintln(stderr, "error: --input is required")
			return 1
		}
	}

	bom, err := readBOM(*inputPath, os.Stdin)
	if err != nil {
		fmt.Fprintf(stderr, "error reading CBOM: %v\n", err)
		return 1
	}
	sum := report.Summarize(bom)
	report.FormatText(sum, stdout)
	return evaluateGate(sum, *failOn, stderr)
}

func runMerge(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("merge", flag.ContinueOnError)
	fs.SetOutput(stderr)

	outputPath := fs.String("o", "-", "Output merged CycloneDX 1.6 JSON path ('-' for stdout)")
	outputLong := fs.String("output", "", "Output merged CycloneDX 1.6 JSON path ('-' for stdout)")
	scopeName := fs.String("name", "merged-cbom", "Metadata component name for the merged CBOM")

	if err := fs.Parse(args); err != nil {
		return 1
	}
	if *outputLong != "" {
		*outputPath = *outputLong
	}

	inputs := fs.Args()
	if len(inputs) < 2 {
		fmt.Fprintln(stderr, "error: merge requires at least 2 input CBOM JSON files")
		return 1
	}

	boms := make([]*cdx.BOM, 0, len(inputs))
	for _, p := range inputs {
		bom, err := readBOM(p, os.Stdin)
		if err != nil {
			fmt.Fprintf(stderr, "error reading %q: %v\n", p, err)
			return 1
		}
		boms = append(boms, bom)
	}

	merged := cbom.Merge(boms, *scopeName, version)
	if err := writeBOM(merged, *outputPath, stdout); err != nil {
		fmt.Fprintf(stderr, "error writing merged CBOM: %v\n", err)
		return 1
	}
	return 0
}

func readBOM(path string, stdin io.Reader) (*cdx.BOM, error) {
	if path == "-" {
		return cbom.DecodeJSON(stdin)
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return cbom.DecodeJSON(f)
}

func writeBOM(bom *cdx.BOM, path string, stdout io.Writer) error {
	if path == "" || path == "-" {
		return cbom.EncodeJSON(bom, stdout)
	}
	f, err := os.Create(path)
	if err != nil {
		return err
	}
	defer f.Close()
	return cbom.EncodeJSON(bom, f)
}

func writeHTML(bom *cdx.BOM, sum report.Summary, title, path string, stdout io.Writer) error {
	opts := report.HTMLOptions{Title: title}
	if path == "" || path == "-" {
		return report.RenderHTML(bom, sum, opts, stdout)
	}
	f, err := os.Create(path)
	if err != nil {
		return err
	}
	defer f.Close()
	return report.RenderHTML(bom, sum, opts, f)
}

func evaluateGate(sum report.Summary, failOn string, stderr io.Writer) int {
	switch strings.ToLower(strings.TrimSpace(failOn)) {
	case "":
		return 0
	case "weak":
		if sum.HasWeakOrDeprecated() {
			return 2
		}
		return 0
	case "vulnerable":
		if sum.HasVulnerableOrWeak() {
			return 2
		}
		return 0
	case "cnsa2":
		if sum.HasNonCNSA2() {
			return 2
		}
		return 0
	default:
		fmt.Fprintf(stderr, "error: invalid --fail-on value %q (valid: weak, vulnerable, cnsa2)\n", failOn)
		return 1
	}
}
