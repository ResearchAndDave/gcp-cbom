package source

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

const maxNDJSONLineBytes = 16 * 1024 * 1024

// NDJSONSource reads Cloud Asset Inventory resource exports formatted as NDJSON
// (including gzipped .gz files, directories, globs, comma-separated paths, stdin "-",
// or top-level JSON arrays).
type NDJSONSource struct {
	path   string
	reader io.Reader
}

// NewNDJSONFileSource creates an AssetSource reading from a file path, directory, glob,
// comma-separated list of paths/globs, or "-" for stdin.
func NewNDJSONFileSource(path string) *NDJSONSource {
	return &NDJSONSource{path: path}
}

// NewNDJSONReaderSource creates an AssetSource reading from an io.Reader.
func NewNDJSONReaderSource(r io.Reader) *NDJSONSource {
	return &NDJSONSource{reader: r}
}

type exportResource struct {
	Location string         `json:"location"`
	Parent   string         `json:"parent"`
	Data     map[string]any `json:"data"`
}

type exportRecord struct {
	Name           string          `json:"name"`
	AssetTypeCamel string          `json:"assetType"`
	AssetTypeSnake string          `json:"asset_type"`
	Ancestors      []string        `json:"ancestors"`
	Resource       *exportResource `json:"resource"`
}

// Fetch streams and parses records, applying opts.AssetTypes and opts.Filter before buffering.
func (s *NDJSONSource) Fetch(ctx context.Context, opts FetchOptions) ([]RawAsset, FetchStats, error) {
	typeFilter := makeTypeFilter(opts.AssetTypes)
	var out []RawAsset
	var stats FetchStats

	if s.reader != nil {
		stats.Files = 1
		if err := streamNDJSONOrArray(ctx, s.reader, typeFilter, opts.Filter, &out, &stats); err != nil {
			return nil, stats, err
		}
		return out, stats, nil
	}

	if strings.TrimSpace(s.path) == "-" {
		stats.Files = 1
		if err := streamNDJSONOrArray(ctx, os.Stdin, typeFilter, opts.Filter, &out, &stats); err != nil {
			return nil, stats, err
		}
		return out, stats, nil
	}

	paths, err := resolveInputPaths(s.path)
	if err != nil {
		return nil, stats, err
	}
	stats.Files = len(paths)

	for _, p := range paths {
		if err := ctx.Err(); err != nil {
			return nil, stats, err
		}
		f, err := os.Open(p)
		if err != nil {
			return nil, stats, fmt.Errorf("open CAI export %q: %w", p, err)
		}
		err = streamNDJSONOrArray(ctx, f, typeFilter, opts.Filter, &out, &stats)
		_ = f.Close()
		if err != nil {
			return nil, stats, fmt.Errorf("%s: %w", p, err)
		}
	}

	return out, stats, nil
}

func makeTypeFilter(assetTypes []string) map[string]struct{} {
	typeFilter := make(map[string]struct{}, len(assetTypes))
	for _, t := range assetTypes {
		if t != "" {
			typeFilter[t] = struct{}{}
		}
	}
	return typeFilter
}

func resolveInputPaths(spec string) ([]string, error) {
	parts := strings.Split(spec, ",")
	var resolved []string
	seen := make(map[string]struct{})

	addFile := func(p string) {
		if _, ok := seen[p]; ok {
			return
		}
		seen[p] = struct{}{}
		resolved = append(resolved, p)
	}

	for _, raw := range parts {
		p := strings.TrimSpace(raw)
		if p == "" {
			continue
		}
		if strings.ContainsAny(p, "*?[") {
			matches, err := filepath.Glob(p)
			if err != nil {
				return nil, fmt.Errorf("invalid glob %q: %w", p, err)
			}
			if len(matches) == 0 {
				return nil, fmt.Errorf("glob %q matched no files", p)
			}
			sort.Strings(matches)
			for _, m := range matches {
				info, err := os.Stat(m)
				if err != nil {
					return nil, fmt.Errorf("stat %q: %w", m, err)
				}
				if !info.IsDir() {
					addFile(m)
				}
			}
			continue
		}

		info, err := os.Stat(p)
		if err != nil {
			return nil, fmt.Errorf("stat CAI export %q: %w", p, err)
		}
		if info.IsDir() {
			entries, err := os.ReadDir(p)
			if err != nil {
				return nil, fmt.Errorf("read directory %q: %w", p, err)
			}
			var dirFiles []string
			for _, e := range entries {
				if e.IsDir() || strings.HasPrefix(e.Name(), ".") {
					continue
				}
				dirFiles = append(dirFiles, filepath.Join(p, e.Name()))
			}
			sort.Strings(dirFiles)
			if len(dirFiles) == 0 {
				return nil, fmt.Errorf("no files found in directory %q", p)
			}
			for _, df := range dirFiles {
				addFile(df)
			}
			continue
		}
		addFile(p)
	}

	if len(resolved) == 0 {
		return nil, fmt.Errorf("no input files resolved from %q", spec)
	}
	return resolved, nil
}

func streamNDJSONOrArray(
	ctx context.Context,
	r io.Reader,
	typeFilter map[string]struct{},
	filter FilterFunc,
	out *[]RawAsset,
	stats *FetchStats,
) error {
	br := bufio.NewReader(r)
	if hdr, err := br.Peek(2); err == nil && len(hdr) == 2 && hdr[0] == 0x1f && hdr[1] == 0x8b {
		gz, err := gzip.NewReader(br)
		if err != nil {
			return fmt.Errorf("open gzip stream: %w", err)
		}
		defer gz.Close()
		br = bufio.NewReader(gz)
	}

	firstNonWS, err := peekFirstNonWhitespace(br)
	if err != nil {
		if err == io.EOF {
			return nil
		}
		return fmt.Errorf("read CAI export: %w", err)
	}

	if firstNonWS == '[' {
		return decodeJSONArray(ctx, br, typeFilter, filter, out, stats)
	}
	return decodeNDJSON(ctx, br, typeFilter, filter, out, stats)
}

func peekFirstNonWhitespace(br *bufio.Reader) (byte, error) {
	for {
		b, err := br.Peek(1)
		if err != nil {
			return 0, err
		}
		if b[0] == ' ' || b[0] == '\t' || b[0] == '\r' || b[0] == '\n' {
			if _, err := br.ReadByte(); err != nil {
				return 0, err
			}
			continue
		}
		return b[0], nil
	}
}

func decodeJSONArray(
	ctx context.Context,
	r io.Reader,
	typeFilter map[string]struct{},
	filter FilterFunc,
	out *[]RawAsset,
	stats *FetchStats,
) error {
	var records []exportRecord
	dec := json.NewDecoder(r)
	if err := dec.Decode(&records); err != nil {
		return fmt.Errorf("decode CAI JSON array: %w", err)
	}
	for i, rec := range records {
		if err := ctx.Err(); err != nil {
			return err
		}
		if err := processRecord(rec, i+1, typeFilter, filter, out, stats); err != nil {
			return err
		}
	}
	return nil
}

func decodeNDJSON(
	ctx context.Context,
	r io.Reader,
	typeFilter map[string]struct{},
	filter FilterFunc,
	out *[]RawAsset,
	stats *FetchStats,
) error {
	scanner := bufio.NewScanner(r)
	scanner.Buffer(make([]byte, 64*1024), maxNDJSONLineBytes)

	lineNum := 0
	for scanner.Scan() {
		if err := ctx.Err(); err != nil {
			return err
		}
		lineNum++
		line := bytes.TrimSpace(scanner.Bytes())
		if len(line) == 0 {
			continue
		}
		var rec exportRecord
		if err := json.Unmarshal(line, &rec); err != nil {
			return fmt.Errorf("parse CAI NDJSON line %d: %w", lineNum, err)
		}
		if err := processRecord(rec, lineNum, typeFilter, filter, out, stats); err != nil {
			return err
		}
	}
	if err := scanner.Err(); err != nil {
		return fmt.Errorf("scan CAI NDJSON: %w", err)
	}
	return nil
}

func processRecord(
	rec exportRecord,
	idx int,
	typeFilter map[string]struct{},
	filter FilterFunc,
	out *[]RawAsset,
	stats *FetchStats,
) error {
	assetType := strings.TrimSpace(rec.AssetTypeCamel)
	if assetType == "" {
		assetType = strings.TrimSpace(rec.AssetTypeSnake)
	}
	if assetType == "" {
		return fmt.Errorf("CAI record %d (%q) missing assetType/asset_type", idx, rec.Name)
	}
	if len(typeFilter) > 0 {
		if _, wanted := typeFilter[assetType]; !wanted {
			return nil
		}
	}

	asset := RawAsset{
		Name:      strings.TrimSpace(rec.Name),
		AssetType: assetType,
		Ancestors: append([]string(nil), rec.Ancestors...),
	}
	if rec.Resource != nil {
		asset.Location = rec.Resource.Location
		asset.Parent = rec.Resource.Parent
		asset.Data = rec.Resource.Data
	}

	stats.Scanned++
	if filter != nil {
		filtered, keep := filter(asset)
		if !keep {
			stats.Filtered++
			return nil
		}
		asset = filtered
	}
	stats.Kept++
	*out = append(*out, asset)
	return nil
}
