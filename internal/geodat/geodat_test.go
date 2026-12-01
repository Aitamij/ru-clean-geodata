package geodat

import (
	"net/netip"
	"slices"
	"testing"
)

func TestGeoSiteProtoRoundTrip(t *testing.T) {
	in := []GeoSite{
		{
			CountryCode: "CATEGORY-RU-NO-BLOCK",
			Domains: []Domain{
				{Type: DomainPlain, Value: "yandex"},
				{Type: DomainRegex, Value: `\.xn--p1ai$`},
				{Type: DomainRootDomain, Value: "sberbank.ru", Attrs: [][]byte{{0x0a, 0x02, 'r', 'u'}}},
				{Type: DomainFull, Value: "www.gosuslugi.ru"},
			},
		},
	}
	raw := EncodeGeoSiteList(in)
	got, err := DecodeGeoSiteList(raw)
	if err != nil {
		t.Fatalf("DecodeGeoSiteList: %v", err)
	}
	if len(got) != 1 || got[0].CountryCode != in[0].CountryCode || len(got[0].Domains) != len(in[0].Domains) {
		t.Fatalf("round-trip mismatch: %+v", got)
	}
	for i, want := range in[0].Domains {
		g := got[0].Domains[i]
		if g.Type != want.Type || g.Value != want.Value || len(g.Attrs) != len(want.Attrs) {
			t.Fatalf("domain[%d] = %+v, want %+v", i, g, want)
		}
	}
}

func TestGeoIPProtoRoundTrip(t *testing.T) {
	in := []GeoIP{
		{
			CountryCode: "RU-NO-BLOCK",
			CIDRs: []netip.Prefix{
				netip.MustParsePrefix("10.0.0.0/8"),
				netip.MustParsePrefix("77.88.0.0/18"),
				netip.MustParsePrefix("2a02:6b8::/32"),
			},
		},
	}
	raw := EncodeGeoIPList(in)
	got, err := DecodeGeoIPList(raw)
	if err != nil {
		t.Fatalf("DecodeGeoIPList: %v", err)
	}
	if len(got) != 1 || got[0].CountryCode != "RU-NO-BLOCK" || !slices.Equal(got[0].CIDRs, in[0].CIDRs) {
		t.Fatalf("round-trip mismatch: %+v", got)
	}
}

func TestSubtractCIDRsExactIPv4AndIPv6(t *testing.T) {
	inc := []netip.Prefix{
		netip.MustParsePrefix("10.0.0.0/24"),
		netip.MustParsePrefix("10.0.1.0/24"), // adjacent, should merge with /24
		netip.MustParsePrefix("2001:db8::/32"),
	}
	exc := []netip.Prefix{
		netip.MustParsePrefix("10.0.0.128/25"),
		netip.MustParsePrefix("2001:db8::/33"),
	}
	out, stats := SubtractCIDRs(inc, exc, nil)
	want := []netip.Prefix{
		netip.MustParsePrefix("10.0.0.0/25"),
		netip.MustParsePrefix("10.0.1.0/24"),
		netip.MustParsePrefix("2001:db8:8000::/33"),
	}
	if !slices.Equal(out, want) {
		t.Fatalf("SubtractCIDRs = %v, want %v", out, want)
	}
	if stats.OutputV4 != 2 || stats.OutputV6 != 1 {
		t.Fatalf("unexpected stats: %+v", stats)
	}
	if err := VerifyNoExcludedCIDRsOverlap(out, exc, nil); err != nil {
		t.Fatalf("VerifyNoExcludedCIDRsOverlap: %v", err)
	}
}

func TestSubtractCIDRsBoundaries(t *testing.T) {
	inc := []netip.Prefix{
		netip.MustParsePrefix("0.0.0.0/31"),
		netip.MustParsePrefix("255.255.255.254/31"),
		netip.MustParsePrefix("::/127"),
		netip.MustParsePrefix("ffff:ffff:ffff:ffff:ffff:ffff:ffff:fffe/127"),
	}
	exc := []netip.Prefix{
		netip.MustParsePrefix("0.0.0.0/32"),
		netip.MustParsePrefix("255.255.255.255/32"),
		netip.MustParsePrefix("::/128"),
		netip.MustParsePrefix("ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff/128"),
	}
	out, _ := SubtractCIDRs(inc, exc, nil)
	want := []netip.Prefix{
		netip.MustParsePrefix("0.0.0.1/32"),
		netip.MustParsePrefix("255.255.255.254/32"),
		netip.MustParsePrefix("::1/128"),
		netip.MustParsePrefix("ffff:ffff:ffff:ffff:ffff:ffff:ffff:fffe/128"),
	}
	if !slices.Equal(out, want) {
		t.Fatalf("boundary SubtractCIDRs = %v, want %v", out, want)
	}
}

func TestSubtractDomainsDynamicTLDAndAncestorDetection(t *testing.T) {
	include := []Domain{
		{Type: DomainRootDomain, Value: "ru"},
		{Type: DomainRootDomain, Value: "su"},
		{Type: DomainRootDomain, Value: "xn--p1ai"},
		{Type: DomainRootDomain, Value: "sberbank.ru"},
		{Type: DomainRootDomain, Value: "gosuslugi.ru"},
		{Type: DomainRootDomain, Value: "habr.com"},
		{Type: DomainRootDomain, Value: "sub.habr.com"},
		{Type: DomainRootDomain, Value: "example.org"},
		{Type: DomainFull, Value: "www.blocked.ru"},
		{Type: DomainRegex, Value: `\.ru$`},
		{Type: DomainRegex, Value: `\.xn--p1ai$`},
	}
	// Note: blocked.ru triggers dropping domain:ru and regexp:\.ru$,
	// blocked.example.org triggers dropping domain:example.org,
	// NO .su and NO .xn--p1ai excluded -> BOTH domain:su and domain:xn--p1ai stay!
	exclude := []Domain{
		{Type: DomainRootDomain, Value: "blocked.ru"},
		{Type: DomainRootDomain, Value: "habr.com"},
		{Type: DomainFull, Value: "blocked.example.org"},
	}

	out, stats := SubtractDomains(include, exclude, nil, true)

	gotFormatted := make([]string, len(out))
	for i, d := range out {
		gotFormatted[i] = d.Format()
	}
	wantFormatted := []string{
		`regexp:\.xn--p1ai$`,
		"domain:gosuslugi.ru",
		"domain:sberbank.ru",
		"domain:su",
		"domain:xn--p1ai",
	}
	if !slices.Equal(gotFormatted, wantFormatted) {
		t.Fatalf("output = %v, want %v", gotFormatted, wantFormatted)
	}
	if !slices.Equal(stats.KeptSingleLabelTLD, []string{"su", "xn--p1ai"}) {
		t.Fatalf("KeptSingleLabelTLD = %v, want [su xn--p1ai]", stats.KeptSingleLabelTLD)
	}
	droppedAncestors := make([]string, len(stats.DroppedAncestors))
	for i, a := range stats.DroppedAncestors {
		droppedAncestors[i] = a.Domain
	}
	if !slices.Contains(droppedAncestors, "ru") || !slices.Contains(droppedAncestors, "example.org") {
		t.Fatalf("DroppedAncestors = %+v, want ru and example.org", stats.DroppedAncestors)
	}
	if err := VerifyNoExcludedDomainsLeak(out, exclude, nil); err != nil {
		t.Fatalf("VerifyNoExcludedDomainsLeak: %v", err)
	}
}

func TestVerifyCatchesLeak(t *testing.T) {
	// If domain:ru were left in output while blocked.ru is excluded, verify must fail.
	out := []Domain{{Type: DomainRootDomain, Value: "ru"}}
	exc := []Domain{{Type: DomainRootDomain, Value: "blocked.ru"}}
	if err := VerifyNoExcludedDomainsLeak(out, exc, nil); err == nil {
		t.Fatal("expected leak detection error, got nil")
	}
}
