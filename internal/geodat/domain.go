package geodat

import (
	"fmt"
	"regexp"
	"slices"
	"strings"
)

// ParseDomainSpec parses Xray domain rule syntax:
//   - "domain:example.com" (default when no prefix is specified)
//   - "full:example.com"
//   - "keyword:foo"
//   - "regexp:.*\\.ru$"
func ParseDomainSpec(raw string) (Domain, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return Domain{}, fmt.Errorf("empty domain spec")
	}
	var d Domain
	switch {
	case strings.HasPrefix(s, "domain:"):
		d = Domain{Type: DomainRootDomain, Value: normalizeHost(strings.TrimPrefix(s, "domain:"))}
	case strings.HasPrefix(s, "full:"):
		d = Domain{Type: DomainFull, Value: normalizeHost(strings.TrimPrefix(s, "full:"))}
	case strings.HasPrefix(s, "keyword:"):
		d = Domain{Type: DomainPlain, Value: strings.ToLower(strings.TrimSpace(strings.TrimPrefix(s, "keyword:")))}
	case strings.HasPrefix(s, "regexp:"):
		val := strings.TrimSpace(strings.TrimPrefix(s, "regexp:"))
		if _, err := regexp.Compile(val); err != nil {
			return Domain{}, fmt.Errorf("invalid regexp %q: %w", val, err)
		}
		d = Domain{Type: DomainRegex, Value: val}
	default:
		d = Domain{Type: DomainRootDomain, Value: normalizeHost(s)}
	}
	if d.Value == "" {
		return Domain{}, fmt.Errorf("empty value in domain spec %q", raw)
	}
	return d, nil
}

func normalizeHost(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	s = strings.TrimSuffix(s, ".")
	s = strings.TrimPrefix(s, ".")
	return s
}

func normalizeDomain(d Domain) Domain {
	if d.Type == DomainRegex {
		d.Value = strings.TrimSpace(d.Value)
		return d
	}
	if d.Type == DomainPlain {
		d.Value = strings.ToLower(strings.TrimSpace(d.Value))
		return d
	}
	d.Value = normalizeHost(d.Value)
	return d
}

// domainSuffixes calls fn for host and every parent suffix (including TLD).
// Example: "a.b.ru" -> "a.b.ru", "b.ru", "ru".
func domainSuffixes(host string, fn func(suffix string) bool) {
	cur := host
	for cur != "" {
		if !fn(cur) {
			return
		}
		idx := strings.IndexByte(cur, '.')
		if idx < 0 || idx+1 >= len(cur) {
			return
		}
		cur = cur[idx+1:]
	}
}

// AncestorDrop records a broader domain: rule automatically removed because at
// least one excluded domain falls under it (e.g. domain:ru when blocked.ru is excluded).
type AncestorDrop struct {
	Domain     string
	MatchCount int
	Samples    []string
}

// DomainStats summarizes GeoSite subtraction for CI reports.
type DomainStats struct {
	SourceCount        int
	ExcludeCount       int
	OutputCount        int
	DroppedExactOrSub  int
	DroppedByPattern   int
	DroppedAncestors   []AncestorDrop
	KeptSingleLabelTLD []string
}

type ancestorInfo struct {
	count   int
	samples []string
}

// SubtractDomains removes every include rule that either:
//  1. is covered by an exclude rule (exact, parent domain:, keyword:, regexp:), or
//  2. would itself match an excluded domain (ancestor/TLD domain: rules, or keyword:/regexp:
//     matching an excluded domain), when autoStripAncestors is true.
//
// forceInclude entries are added afterwards, then the result is deduplicated and sorted.
func SubtractDomains(include, exclude, forceInclude []Domain, autoStripAncestors bool) ([]Domain, DomainStats) {
	stats := DomainStats{
		SourceCount:  len(include),
		ExcludeCount: len(exclude),
	}

	excludedFull := make(map[string]struct{})
	excludedRoot := make(map[string]struct{})
	var excludedKeywords []string
	var excludedRegexps []*regexp.Regexp
	excludedRegexRaw := make(map[string]struct{})

	// excludedAncestors maps every suffix (including TLDs) of every excluded domain/full
	// to the number and sample names of excluded domains under it.
	excludedAncestors := make(map[string]*ancestorInfo)
	var excludedLiterals []string

	recordAncestor := func(host string) {
		excludedLiterals = append(excludedLiterals, host)
		domainSuffixes(host, func(sfx string) bool {
			info := excludedAncestors[sfx]
			if info == nil {
				info = &ancestorInfo{}
				excludedAncestors[sfx] = info
			}
			info.count++
			if len(info.samples) < 3 && !slices.Contains(info.samples, host) {
				info.samples = append(info.samples, host)
			}
			return true
		})
	}

	for _, raw := range exclude {
		e := normalizeDomain(raw)
		if e.Value == "" {
			continue
		}
		switch e.Type {
		case DomainFull:
			if _, seen := excludedFull[e.Value]; !seen {
				excludedFull[e.Value] = struct{}{}
				recordAncestor(e.Value)
			}
		case DomainRootDomain:
			if _, seen := excludedRoot[e.Value]; !seen {
				excludedRoot[e.Value] = struct{}{}
				recordAncestor(e.Value)
			}
		case DomainPlain:
			excludedKeywords = append(excludedKeywords, e.Value)
		case DomainRegex:
			excludedRegexRaw[e.Value] = struct{}{}
			if re, err := regexp.Compile(e.Value); err == nil {
				excludedRegexps = append(excludedRegexps, re)
			}
		}
	}

	matchedByExcludeRoot := func(host string) bool {
		found := false
		domainSuffixes(host, func(sfx string) bool {
			if _, ok := excludedRoot[sfx]; ok {
				found = true
				return false
			}
			return true
		})
		return found
	}

	matchedByExcludePattern := func(val string) bool {
		for _, kw := range excludedKeywords {
			if strings.Contains(val, kw) {
				return true
			}
		}
		for _, re := range excludedRegexps {
			if re.MatchString(val) {
				return true
			}
		}
		return false
	}

	droppedAncestorMap := make(map[string]AncestorDrop)
	kept := make([]Domain, 0, len(include))

	for _, raw := range include {
		d := normalizeDomain(raw)
		if d.Value == "" {
			continue
		}
		switch d.Type {
		case DomainFull:
			if _, ok := excludedFull[d.Value]; ok || matchedByExcludeRoot(d.Value) {
				stats.DroppedExactOrSub++
				continue
			}
			if matchedByExcludePattern(d.Value) {
				stats.DroppedByPattern++
				continue
			}
			kept = append(kept, d)

		case DomainRootDomain:
			if matchedByExcludeRoot(d.Value) {
				stats.DroppedExactOrSub++
				continue
			}
			if autoStripAncestors {
				if info, ok := excludedAncestors[d.Value]; ok {
					// Record ancestor drops (broader than exact match in excludedRoot).
					if _, seen := droppedAncestorMap[d.Value]; !seen {
						droppedAncestorMap[d.Value] = AncestorDrop{
							Domain:     d.Value,
							MatchCount: info.count,
							Samples:    append([]string(nil), info.samples...),
						}
					}
					continue
				}
			} else if _, ok := excludedFull[d.Value]; ok {
				stats.DroppedExactOrSub++
				continue
			}
			if matchedByExcludePattern(d.Value) {
				stats.DroppedByPattern++
				continue
			}
			kept = append(kept, d)

		case DomainPlain:
			if slices.Contains(excludedKeywords, d.Value) {
				stats.DroppedExactOrSub++
				continue
			}
			if autoStripAncestors {
				leaks := false
				for _, lit := range excludedLiterals {
					if strings.Contains(lit, d.Value) {
						leaks = true
						break
					}
				}
				if leaks {
					stats.DroppedByPattern++
					continue
				}
			}
			kept = append(kept, d)

		case DomainRegex:
			if _, ok := excludedRegexRaw[d.Value]; ok {
				stats.DroppedExactOrSub++
				continue
			}
			if autoStripAncestors {
				if re, err := regexp.Compile(d.Value); err == nil {
					leaks := false
					for _, lit := range excludedLiterals {
						if re.MatchString(lit) {
							leaks = true
							break
						}
					}
					if leaks {
						stats.DroppedByPattern++
						continue
					}
				}
			}
			kept = append(kept, d)
		}
	}

	for _, raw := range forceInclude {
		d := normalizeDomain(raw)
		if d.Value != "" {
			kept = append(kept, d)
		}
	}

	out := dedupAndSortDomains(kept)

	for _, d := range out {
		if d.Type == DomainRootDomain && !strings.Contains(d.Value, ".") {
			stats.KeptSingleLabelTLD = append(stats.KeptSingleLabelTLD, d.Value)
		}
	}
	for _, drop := range droppedAncestorMap {
		stats.DroppedAncestors = append(stats.DroppedAncestors, drop)
	}
	slices.SortFunc(stats.DroppedAncestors, func(a, b AncestorDrop) int {
		if a.MatchCount != b.MatchCount {
			if a.MatchCount > b.MatchCount {
				return -1
			}
			return 1
		}
		return strings.Compare(a.Domain, b.Domain)
	})

	stats.OutputCount = len(out)
	return out, stats
}

func dedupAndSortDomains(in []Domain) []Domain {
	if len(in) == 0 {
		return nil
	}
	slices.SortFunc(in, func(a, b Domain) int {
		if a.Type != b.Type {
			if a.Type < b.Type {
				return -1
			}
			return 1
		}
		return strings.Compare(a.Value, b.Value)
	})
	out := make([]Domain, 0, len(in))
	for _, d := range in {
		if len(out) > 0 && out[len(out)-1].Type == d.Type && out[len(out)-1].Value == d.Value {
			continue
		}
		out = append(out, d)
	}
	return out
}

// DomainMatcher evaluates whether a hostname matches a GeoSite rule set (mirroring Xray).
type DomainMatcher struct {
	full     map[string]struct{}
	root     map[string]struct{}
	keywords []string
	regexps  []*regexp.Regexp
}

// NewDomainMatcher compiles a Domain slice into a matcher.
func NewDomainMatcher(domains []Domain) (*DomainMatcher, error) {
	m := &DomainMatcher{
		full: make(map[string]struct{}),
		root: make(map[string]struct{}),
	}
	for _, raw := range domains {
		d := normalizeDomain(raw)
		if d.Value == "" {
			continue
		}
		switch d.Type {
		case DomainFull:
			m.full[d.Value] = struct{}{}
		case DomainRootDomain:
			m.root[d.Value] = struct{}{}
		case DomainPlain:
			m.keywords = append(m.keywords, d.Value)
		case DomainRegex:
			re, err := regexp.Compile(d.Value)
			if err != nil {
				return nil, fmt.Errorf("compile regex %q: %w", d.Value, err)
			}
			m.regexps = append(m.regexps, re)
		}
	}
	return m, nil
}

// Match returns the matching rule string and true if host matches this rule set.
func (m *DomainMatcher) Match(host string) (string, bool) {
	h := normalizeHost(host)
	if h == "" {
		return "", false
	}
	if _, ok := m.full[h]; ok {
		return "full:" + h, true
	}
	var matchedRoot string
	domainSuffixes(h, func(sfx string) bool {
		if _, ok := m.root[sfx]; ok {
			matchedRoot = "domain:" + sfx
			return false
		}
		return true
	})
	if matchedRoot != "" {
		return matchedRoot, true
	}
	for _, kw := range m.keywords {
		if strings.Contains(h, kw) {
			return "keyword:" + kw, true
		}
	}
	for _, re := range m.regexps {
		if re.MatchString(h) {
			return "regexp:" + re.String(), true
		}
	}
	return "", false
}

// VerifyNoExcludedDomainsLeak ensures no excluded domain/full host matches the output
// matcher (unless explicitly allowed via forceInclude).
func VerifyNoExcludedDomainsLeak(output, exclude, forceInclude []Domain) error {
	matcher, err := NewDomainMatcher(output)
	if err != nil {
		return err
	}
	forceMatcher, err := NewDomainMatcher(forceInclude)
	if err != nil {
		return err
	}
	for _, raw := range exclude {
		e := normalizeDomain(raw)
		if e.Type != DomainRootDomain && e.Type != DomainFull {
			continue
		}
		if e.Value == "" {
			continue
		}
		if _, forced := forceMatcher.Match(e.Value); forced {
			continue
		}
		if rule, hit := matcher.Match(e.Value); hit {
			return fmt.Errorf("excluded domain %q leaked via output rule %q", e.Format(), rule)
		}
	}
	return nil
}
