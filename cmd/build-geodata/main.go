package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/Aitamij/ru-clean-geodata/internal/geodat"
)

type Config struct {
	GeoSite GeoSiteConfig `json:"geosite"`
	GeoIP   GeoIPConfig   `json:"geoip"`
}

type GeoSiteConfig struct {
	SourceURL                  string   `json:"source_url"`
	OutputFile                 string   `json:"output_file"`
	OutputCategory             string   `json:"output_category"`
	IncludeCategories          []string `json:"include_categories"`
	IncludeDomains             []string `json:"include_domains"`
	ExcludeCategories          []string `json:"exclude_categories"`
	ExcludeDomains             []string `json:"exclude_domains"`
	ForceIncludeDomains        []string `json:"force_include_domains"`
	AutoStripConflictingParent *bool    `json:"auto_strip_conflicting_ancestors"`
}

type GeoIPConfig struct {
	SourceURL         string   `json:"source_url"`
	OutputFile        string   `json:"output_file"`
	OutputCategory    string   `json:"output_category"`
	IncludeCategories []string `json:"include_categories"`
	IncludeCIDRs      []string `json:"include_cidrs"`
	ExcludeCategories []string `json:"exclude_categories"`
	ExcludeCIDRs      []string `json:"exclude_cidrs"`
	ForceIncludeCIDRs []string `json:"force_include_cidrs"`
}

func main() {
	cfgPath := flag.String("config", "config.json", "path to config.json")
	outDir := flag.String("out-dir", "dist", "output directory for generated .dat files")
	summaryPath := flag.String("summary", "", "optional path to write a Markdown build summary")
	flag.Parse()

	if err := run(*cfgPath, *outDir, *summaryPath); err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(1)
	}
}

func run(cfgPath, outDir, summaryPath string) error {
	rawCfg, err := os.ReadFile(cfgPath)
	if err != nil {
		return fmt.Errorf("read config %s: %w", cfgPath, err)
	}
	var cfg Config
	if err := json.Unmarshal(rawCfg, &cfg); err != nil {
		return fmt.Errorf("parse config %s: %w", cfgPath, err)
	}
	if err := os.MkdirAll(outDir, 0o755); err != nil {
		return fmt.Errorf("create out dir %s: %w", outDir, err)
	}

	var report strings.Builder
	report.WriteString("## Build Summary (`ru-clean-geodata`)\n\n")
	fmt.Fprintf(&report, "Built at: `%s`\n\n", time.Now().UTC().Format(time.RFC3339))

	siteHash, siteSize, siteStats, err := buildGeoSite(cfg.GeoSite, outDir)
	if err != nil {
		return fmt.Errorf("build geosite: %w", err)
	}
	ipHash, ipSize, ipStats, err := buildGeoIP(cfg.GeoIP, outDir)
	if err != nil {
		return fmt.Errorf("build geoip: %w", err)
	}

	fmt.Fprintf(&report, "### GeoSite: `%s` (category `%s`)\n", cfg.GeoSite.OutputFile, strings.ToLower(cfg.GeoSite.OutputCategory))
	fmt.Fprintf(&report, "- Source include rules: **%d** (`%s`)\n", siteStats.SourceCount, strings.Join(cfg.GeoSite.IncludeCategories, ", "))
	fmt.Fprintf(&report, "- Exclude rules: **%d** (`%s` + %d custom)\n", siteStats.ExcludeCount, strings.Join(cfg.GeoSite.ExcludeCategories, ", "), len(cfg.GeoSite.ExcludeDomains))
	fmt.Fprintf(&report, "- Output rules: **%d** (size: `%d` bytes, SHA256: `%s`)\n", siteStats.OutputCount, siteSize, siteHash)
	fmt.Fprintf(&report, "- Dropped exact/subdomain rules: **%d**, dropped by keyword/regex overlap: **%d**\n", siteStats.DroppedExactOrSub, siteStats.DroppedByPattern)
	if len(siteStats.KeptSingleLabelTLD) > 0 {
		fmt.Fprintf(&report, "- Kept single-label TLDs (zero excluded matches): `%s`\n", strings.Join(siteStats.KeptSingleLabelTLD, "`, `"))
	} else {
		report.WriteString("- Kept single-label TLDs: _none_\n")
	}
	if len(siteStats.DroppedAncestors) > 0 {
		report.WriteString("- Auto-dropped broader `domain:` ancestor/TLD rules conflicting with excluded domains:\n")
		limit := min(len(siteStats.DroppedAncestors), 25)
		for _, a := range siteStats.DroppedAncestors[:limit] {
			fmt.Fprintf(&report, "  - `domain:%s` — matched **%d** excluded domain(s), e.g. `%s`\n", a.Domain, a.MatchCount, strings.Join(a.Samples, "`, `"))
		}
		if len(siteStats.DroppedAncestors) > limit {
			fmt.Fprintf(&report, "  - _...and %d more_\n", len(siteStats.DroppedAncestors)-limit)
		}
	}
	report.WriteString("\n")

	fmt.Fprintf(&report, "### GeoIP: `%s` (category `%s`)\n", cfg.GeoIP.OutputFile, strings.ToLower(cfg.GeoIP.OutputCategory))
	fmt.Fprintf(&report, "- Source include CIDRs: **%d** IPv4, **%d** IPv6 (`%s`)\n", ipStats.IncludeV4, ipStats.IncludeV6, strings.Join(cfg.GeoIP.IncludeCategories, ", "))
	fmt.Fprintf(&report, "- Exclude CIDRs: **%d** IPv4, **%d** IPv6 (`%s` + %d custom)\n", ipStats.ExcludeV4, ipStats.ExcludeV6, strings.Join(cfg.GeoIP.ExcludeCategories, ", "), len(cfg.GeoIP.ExcludeCIDRs))
	fmt.Fprintf(&report, "- Output CIDRs: **%d** IPv4, **%d** IPv6 (size: `%d` bytes, SHA256: `%s`)\n", ipStats.OutputV4, ipStats.OutputV6, ipSize, ipHash)

	fmt.Print(report.String())
	if summaryPath != "" {
		if err := os.WriteFile(summaryPath, []byte(report.String()), 0o644); err != nil {
			return fmt.Errorf("write summary %s: %w", summaryPath, err)
		}
	}
	return nil
}

func buildGeoSite(cfg GeoSiteConfig, outDir string) (string, int, geodat.DomainStats, error) {
	if cfg.OutputFile == "" || cfg.OutputCategory == "" {
		return "", 0, geodat.DomainStats{}, errors.New("output_file and output_category are required")
	}
	raw, err := fetchSource(cfg.SourceURL)
	if err != nil {
		return "", 0, geodat.DomainStats{}, err
	}
	entries, err := geodat.DecodeGeoSiteList(raw)
	if err != nil {
		return "", 0, geodat.DomainStats{}, fmt.Errorf("decode source geosite: %w", err)
	}
	byCode := make(map[string][]geodat.Domain, len(entries))
	for _, e := range entries {
		code := strings.ToUpper(strings.TrimSpace(e.CountryCode))
		byCode[code] = append(byCode[code], e.Domains...)
	}

	var inc []geodat.Domain
	for _, cat := range cfg.IncludeCategories {
		code := strings.ToUpper(strings.TrimSpace(cat))
		doms, ok := byCode[code]
		if !ok {
			return "", 0, geodat.DomainStats{}, fmt.Errorf("include category %q not found in source geosite", cat)
		}
		inc = append(inc, doms...)
	}
	for _, s := range cfg.IncludeDomains {
		d, err := geodat.ParseDomainSpec(s)
		if err != nil {
			return "", 0, geodat.DomainStats{}, fmt.Errorf("include_domains %q: %w", s, err)
		}
		inc = append(inc, d)
	}

	var exc []geodat.Domain
	for _, cat := range cfg.ExcludeCategories {
		code := strings.ToUpper(strings.TrimSpace(cat))
		doms, ok := byCode[code]
		if !ok {
			return "", 0, geodat.DomainStats{}, fmt.Errorf("exclude category %q not found in source geosite", cat)
		}
		exc = append(exc, doms...)
	}
	for _, s := range cfg.ExcludeDomains {
		d, err := geodat.ParseDomainSpec(s)
		if err != nil {
			return "", 0, geodat.DomainStats{}, fmt.Errorf("exclude_domains %q: %w", s, err)
		}
		exc = append(exc, d)
	}

	var force []geodat.Domain
	for _, s := range cfg.ForceIncludeDomains {
		d, err := geodat.ParseDomainSpec(s)
		if err != nil {
			return "", 0, geodat.DomainStats{}, fmt.Errorf("force_include_domains %q: %w", s, err)
		}
		force = append(force, d)
	}

	autoStrip := true
	if cfg.AutoStripConflictingParent != nil {
		autoStrip = *cfg.AutoStripConflictingParent
	}

	outDomains, stats := geodat.SubtractDomains(inc, exc, force, autoStrip)
	if len(outDomains) == 0 {
		return "", 0, stats, errors.New("resulting geosite category is empty")
	}

	outCode := strings.ToUpper(strings.TrimSpace(cfg.OutputCategory))
	encoded := geodat.EncodeGeoSiteList([]geodat.GeoSite{{
		CountryCode: outCode,
		Domains:     outDomains,
	}})

	outPath := filepath.Join(outDir, cfg.OutputFile)
	if err := os.WriteFile(outPath, encoded, 0o644); err != nil {
		return "", 0, stats, fmt.Errorf("write %s: %w", outPath, err)
	}

	// Self-verify the written .dat file by re-reading and testing zero leakage.
	reRead, err := os.ReadFile(outPath)
	if err != nil {
		return "", 0, stats, fmt.Errorf("re-read %s: %w", outPath, err)
	}
	decoded, err := geodat.DecodeGeoSiteList(reRead)
	if err != nil {
		return "", 0, stats, fmt.Errorf("verify decode %s: %w", outPath, err)
	}
	if len(decoded) != 1 || decoded[0].CountryCode != outCode || len(decoded[0].Domains) != len(outDomains) {
		return "", 0, stats, fmt.Errorf("verify mismatch in %s", outPath)
	}
	if autoStrip {
		if err := geodat.VerifyNoExcludedDomainsLeak(decoded[0].Domains, exc, force); err != nil {
			return "", 0, stats, fmt.Errorf("leak verification failed: %w", err)
		}
	}

	sum := sha256.Sum256(reRead)
	return hex.EncodeToString(sum[:]), len(reRead), stats, nil
}

func buildGeoIP(cfg GeoIPConfig, outDir string) (string, int, geodat.CIDRStats, error) {
	if cfg.OutputFile == "" || cfg.OutputCategory == "" {
		return "", 0, geodat.CIDRStats{}, errors.New("output_file and output_category are required")
	}
	raw, err := fetchSource(cfg.SourceURL)
	if err != nil {
		return "", 0, geodat.CIDRStats{}, err
	}
	entries, err := geodat.DecodeGeoIPList(raw)
	if err != nil {
		return "", 0, geodat.CIDRStats{}, fmt.Errorf("decode source geoip: %w", err)
	}
	byCode := make(map[string][]netip.Prefix, len(entries))
	for _, e := range entries {
		code := strings.ToUpper(strings.TrimSpace(e.CountryCode))
		byCode[code] = append(byCode[code], e.CIDRs...)
	}

	var inc []netip.Prefix
	for _, cat := range cfg.IncludeCategories {
		code := strings.ToUpper(strings.TrimSpace(cat))
		cidrs, ok := byCode[code]
		if !ok {
			return "", 0, geodat.CIDRStats{}, fmt.Errorf("include category %q not found in source geoip", cat)
		}
		inc = append(inc, cidrs...)
	}
	for _, s := range cfg.IncludeCIDRs {
		p, err := geodat.ParseCIDR(s)
		if err != nil {
			return "", 0, geodat.CIDRStats{}, fmt.Errorf("include_cidrs %q: %w", s, err)
		}
		inc = append(inc, p)
	}

	var exc []netip.Prefix
	for _, cat := range cfg.ExcludeCategories {
		code := strings.ToUpper(strings.TrimSpace(cat))
		cidrs, ok := byCode[code]
		if !ok {
			return "", 0, geodat.CIDRStats{}, fmt.Errorf("exclude category %q not found in source geoip", cat)
		}
		exc = append(exc, cidrs...)
	}
	for _, s := range cfg.ExcludeCIDRs {
		p, err := geodat.ParseCIDR(s)
		if err != nil {
			return "", 0, geodat.CIDRStats{}, fmt.Errorf("exclude_cidrs %q: %w", s, err)
		}
		exc = append(exc, p)
	}

	var force []netip.Prefix
	for _, s := range cfg.ForceIncludeCIDRs {
		p, err := geodat.ParseCIDR(s)
		if err != nil {
			return "", 0, geodat.CIDRStats{}, fmt.Errorf("force_include_cidrs %q: %w", s, err)
		}
		force = append(force, p)
	}

	outCIDRs, stats := geodat.SubtractCIDRs(inc, exc, force)
	if len(outCIDRs) == 0 {
		return "", 0, stats, errors.New("resulting geoip category is empty")
	}

	outCode := strings.ToUpper(strings.TrimSpace(cfg.OutputCategory))
	encoded := geodat.EncodeGeoIPList([]geodat.GeoIP{{
		CountryCode: outCode,
		CIDRs:       outCIDRs,
	}})

	outPath := filepath.Join(outDir, cfg.OutputFile)
	if err := os.WriteFile(outPath, encoded, 0o644); err != nil {
		return "", 0, stats, fmt.Errorf("write %s: %w", outPath, err)
	}

	reRead, err := os.ReadFile(outPath)
	if err != nil {
		return "", 0, stats, fmt.Errorf("re-read %s: %w", outPath, err)
	}
	decoded, err := geodat.DecodeGeoIPList(reRead)
	if err != nil {
		return "", 0, stats, fmt.Errorf("verify decode %s: %w", outPath, err)
	}
	if len(decoded) != 1 || decoded[0].CountryCode != outCode || len(decoded[0].CIDRs) != len(outCIDRs) {
		return "", 0, stats, fmt.Errorf("verify mismatch in %s", outPath)
	}
	if err := geodat.VerifyNoExcludedCIDRsOverlap(decoded[0].CIDRs, exc, force); err != nil {
		return "", 0, stats, fmt.Errorf("overlap verification failed: %w", err)
	}

	sum := sha256.Sum256(reRead)
	return hex.EncodeToString(sum[:]), len(reRead), stats, nil
}

func fetchSource(source string) ([]byte, error) {
	source = strings.TrimSpace(source)
	if source == "" {
		return nil, errors.New("empty source_url")
	}
	if strings.HasPrefix(source, "http://") || strings.HasPrefix(source, "https://") {
		client := &http.Client{Timeout: 180 * time.Second}
		resp, err := client.Get(source)
		if err != nil {
			return nil, fmt.Errorf("download %s: %w", source, err)
		}
		defer resp.Body.Close()
		if resp.StatusCode < 200 || resp.StatusCode >= 300 {
			return nil, fmt.Errorf("download %s: HTTP %d", source, resp.StatusCode)
		}
		const maxBytes = 256 << 20 // 256 MiB
		data, err := io.ReadAll(io.LimitReader(resp.Body, maxBytes+1))
		if err != nil {
			return nil, fmt.Errorf("read body %s: %w", source, err)
		}
		if len(data) > maxBytes {
			return nil, fmt.Errorf("source %s exceeds %d bytes", source, maxBytes)
		}
		return data, nil
	}
	return os.ReadFile(source)
}
