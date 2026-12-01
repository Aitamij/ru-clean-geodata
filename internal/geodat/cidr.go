package geodat

import (
	"fmt"
	"math/bits"
	"net/netip"
	"slices"
	"strings"
)

// u128 is an unsigned 128-bit integer used for exact IPv4 and IPv6 interval math.
type u128 struct {
	hi uint64
	lo uint64
}

func (a u128) cmp(b u128) int {
	if a.hi < b.hi {
		return -1
	}
	if a.hi > b.hi {
		return 1
	}
	if a.lo < b.lo {
		return -1
	}
	if a.lo > b.lo {
		return 1
	}
	return 0
}

func (a u128) add1() (u128, bool) {
	lo, carry := bits.Add64(a.lo, 1, 0)
	hi, overflow := bits.Add64(a.hi, 0, carry)
	return u128{hi: hi, lo: lo}, overflow != 0
}

func (a u128) sub1() u128 {
	lo, borrow := bits.Sub64(a.lo, 1, 0)
	hi, _ := bits.Sub64(a.hi, 0, borrow)
	return u128{hi: hi, lo: lo}
}

func (a u128) sub(b u128) u128 {
	lo, borrow := bits.Sub64(a.lo, b.lo, 0)
	hi, _ := bits.Sub64(a.hi, b.hi, borrow)
	return u128{hi: hi, lo: lo}
}

func (a u128) trailingZeros() int {
	if a.lo != 0 {
		return bits.TrailingZeros64(a.lo)
	}
	if a.hi != 0 {
		return 64 + bits.TrailingZeros64(a.hi)
	}
	return 128
}

func (a u128) bitLen() int {
	if a.hi != 0 {
		return 64 + bits.Len64(a.hi)
	}
	return bits.Len64(a.lo)
}

func u128Pow2Minus1(k int) u128 {
	if k <= 0 {
		return u128{}
	}
	if k < 64 {
		return u128{lo: (uint64(1) << k) - 1}
	}
	if k == 64 {
		return u128{lo: ^uint64(0)}
	}
	if k < 128 {
		return u128{hi: (uint64(1) << (k - 64)) - 1, lo: ^uint64(0)}
	}
	return u128{hi: ^uint64(0), lo: ^uint64(0)}
}

func u128FromAddr(addr netip.Addr) u128 {
	addr = addr.Unmap()
	if addr.Is4() {
		b := addr.As4()
		v := uint64(b[0])<<24 | uint64(b[1])<<16 | uint64(b[2])<<8 | uint64(b[3])
		return u128{lo: v}
	}
	b := addr.As16()
	hi := uint64(b[0])<<56 | uint64(b[1])<<48 | uint64(b[2])<<40 | uint64(b[3])<<32 |
		uint64(b[4])<<24 | uint64(b[5])<<16 | uint64(b[6])<<8 | uint64(b[7])
	lo := uint64(b[8])<<56 | uint64(b[9])<<48 | uint64(b[10])<<40 | uint64(b[11])<<32 |
		uint64(b[12])<<24 | uint64(b[13])<<16 | uint64(b[14])<<8 | uint64(b[15])
	return u128{hi: hi, lo: lo}
}

func addrFromU128(v u128, is6 bool) netip.Addr {
	if !is6 {
		return netip.AddrFrom4([4]byte{
			byte(v.lo >> 24),
			byte(v.lo >> 16),
			byte(v.lo >> 8),
			byte(v.lo),
		})
	}
	return netip.AddrFrom16([16]byte{
		byte(v.hi >> 56), byte(v.hi >> 48), byte(v.hi >> 40), byte(v.hi >> 32),
		byte(v.hi >> 24), byte(v.hi >> 16), byte(v.hi >> 8), byte(v.hi),
		byte(v.lo >> 56), byte(v.lo >> 48), byte(v.lo >> 40), byte(v.lo >> 32),
		byte(v.lo >> 24), byte(v.lo >> 16), byte(v.lo >> 8), byte(v.lo),
	})
}

type ipRange struct {
	start u128
	end   u128 // inclusive
}

func prefixToRange(p netip.Prefix) ipRange {
	p = p.Masked()
	addr := p.Addr().Unmap()
	start := u128FromAddr(addr)
	hostBits := addr.BitLen() - p.Bits()
	mask := u128Pow2Minus1(hostBits)
	end := u128{hi: start.hi | mask.hi, lo: start.lo | mask.lo}
	return ipRange{start: start, end: end}
}

func normalizeRanges(ranges []ipRange) []ipRange {
	if len(ranges) == 0 {
		return nil
	}
	slices.SortFunc(ranges, func(a, b ipRange) int {
		if c := a.start.cmp(b.start); c != 0 {
			return c
		}
		return a.end.cmp(b.end)
	})
	out := make([]ipRange, 0, len(ranges))
	cur := ranges[0]
	for _, r := range ranges[1:] {
		nextEnd, overflow := cur.end.add1()
		if overflow || r.start.cmp(nextEnd) <= 0 {
			if r.end.cmp(cur.end) > 0 {
				cur.end = r.end
			}
			continue
		}
		out = append(out, cur)
		cur = r
	}
	out = append(out, cur)
	return out
}

func subtractRanges(inc, exc []ipRange) []ipRange {
	inc = normalizeRanges(inc)
	exc = normalizeRanges(exc)
	if len(inc) == 0 || len(exc) == 0 {
		return inc
	}
	out := make([]ipRange, 0, len(inc))
	j := 0
	for _, r := range inc {
		curStart := r.start
		curEnd := r.end
		for j < len(exc) && exc[j].end.cmp(curStart) < 0 {
			j++
		}
		k := j
		done := false
		for k < len(exc) && exc[k].start.cmp(curEnd) <= 0 {
			e := exc[k]
			if e.start.cmp(curStart) > 0 {
				out = append(out, ipRange{start: curStart, end: e.start.sub1()})
			}
			if e.end.cmp(curEnd) >= 0 {
				done = true
				break
			}
			next, overflow := e.end.add1()
			if overflow {
				done = true
				break
			}
			curStart = next
			k++
		}
		if !done {
			out = append(out, ipRange{start: curStart, end: curEnd})
		}
	}
	return out
}

func rangesToPrefixes(ranges []ipRange, is6 bool) []netip.Prefix {
	totalBits := 32
	if is6 {
		totalBits = 128
	}
	var out []netip.Prefix
	for _, r := range ranges {
		cur := r.start
		for {
			// Max block size aligned to cur.
			maxAlign := cur.trailingZeros()
			if maxAlign > totalBits {
				maxAlign = totalBits
			}
			// Max block size fitting within [cur, r.end].
			diff := r.end.sub(cur)
			spanPlusOne, overflow := diff.add1()
			var maxFit int
			if overflow {
				maxFit = totalBits
			} else {
				maxFit = spanPlusOne.bitLen() - 1
				if maxFit > totalBits {
					maxFit = totalBits
				}
			}
			hostBits := maxAlign
			if maxFit < hostBits {
				hostBits = maxFit
			}
			prefixBits := totalBits - hostBits
			out = append(out, netip.PrefixFrom(addrFromU128(cur, is6), prefixBits))

			blockEnd := u128{
				hi: cur.hi | u128Pow2Minus1(hostBits).hi,
				lo: cur.lo | u128Pow2Minus1(hostBits).lo,
			}
			if blockEnd.cmp(r.end) >= 0 {
				break
			}
			next, ov := blockEnd.add1()
			if ov {
				break
			}
			cur = next
		}
	}
	return out
}

// ParseCIDR parses an IP or CIDR string into a canonical netip.Prefix.
func ParseCIDR(raw string) (netip.Prefix, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return netip.Prefix{}, fmt.Errorf("empty CIDR")
	}
	if strings.Contains(s, "/") {
		p, err := netip.ParsePrefix(s)
		if err != nil {
			return netip.Prefix{}, err
		}
		addr := p.Addr().Unmap()
		if addr.Is4() && p.Addr().Is4In6() {
			return netip.PrefixFrom(addr, p.Bits()-96).Masked(), nil
		}
		return p.Masked(), nil
	}
	a, err := netip.ParseAddr(s)
	if err != nil {
		return netip.Prefix{}, err
	}
	a = a.Unmap()
	return netip.PrefixFrom(a, a.BitLen()), nil
}

// CIDRStats summarizes GeoIP set subtraction.
type CIDRStats struct {
	IncludeV4 int
	IncludeV6 int
	ExcludeV4 int
	ExcludeV6 int
	OutputV4  int
	OutputV6  int
}

// SubtractCIDRs computes ((include \ exclude) U forceInclude) as minimal sorted prefixes.
func SubtractCIDRs(include, exclude, forceInclude []netip.Prefix) ([]netip.Prefix, CIDRStats) {
	var inc4, inc6, exc4, exc6, force4, force6 []ipRange
	for _, p := range include {
		addr := p.Addr().Unmap()
		if addr.Is4() {
			inc4 = append(inc4, prefixToRange(p))
		} else {
			inc6 = append(inc6, prefixToRange(p))
		}
	}
	for _, p := range exclude {
		addr := p.Addr().Unmap()
		if addr.Is4() {
			exc4 = append(exc4, prefixToRange(p))
		} else {
			exc6 = append(exc6, prefixToRange(p))
		}
	}
	for _, p := range forceInclude {
		addr := p.Addr().Unmap()
		if addr.Is4() {
			force4 = append(force4, prefixToRange(p))
		} else {
			force6 = append(force6, prefixToRange(p))
		}
	}

	res4 := subtractRanges(inc4, exc4)
	if len(force4) > 0 {
		res4 = normalizeRanges(append(res4, force4...))
	}
	res6 := subtractRanges(inc6, exc6)
	if len(force6) > 0 {
		res6 = normalizeRanges(append(res6, force6...))
	}

	p4 := rangesToPrefixes(res4, false)
	p6 := rangesToPrefixes(res6, true)

	out := make([]netip.Prefix, 0, len(p4)+len(p6))
	out = append(out, p4...)
	out = append(out, p6...)

	stats := CIDRStats{
		IncludeV4: len(inc4),
		IncludeV6: len(inc6),
		ExcludeV4: len(exc4),
		ExcludeV6: len(exc6),
		OutputV4:  len(p4),
		OutputV6:  len(p6),
	}
	return out, stats
}

// VerifyNoExcludedCIDRsOverlap checks that no excluded CIDR (unless in forceInclude)
// overlaps any prefix in output.
func VerifyNoExcludedCIDRsOverlap(output, exclude, forceInclude []netip.Prefix) error {
	var out4, out6, exc4, exc6, force4, force6 []ipRange
	for _, p := range output {
		if p.Addr().Unmap().Is4() {
			out4 = append(out4, prefixToRange(p))
		} else {
			out6 = append(out6, prefixToRange(p))
		}
	}
	for _, p := range exclude {
		if p.Addr().Unmap().Is4() {
			exc4 = append(exc4, prefixToRange(p))
		} else {
			exc6 = append(exc6, prefixToRange(p))
		}
	}
	for _, p := range forceInclude {
		if p.Addr().Unmap().Is4() {
			force4 = append(force4, prefixToRange(p))
		} else {
			force6 = append(force6, prefixToRange(p))
		}
	}
	effExc4 := subtractRanges(exc4, force4)
	effExc6 := subtractRanges(exc6, force6)
	if bad, ok := firstOverlap(normalizeRanges(out4), effExc4, false); ok {
		return fmt.Errorf("excluded IPv4 address %s leaked into output", bad)
	}
	if bad, ok := firstOverlap(normalizeRanges(out6), effExc6, true); ok {
		return fmt.Errorf("excluded IPv6 address %s leaked into output", bad)
	}
	return nil
}

func firstOverlap(a, b []ipRange, is6 bool) (netip.Addr, bool) {
	i, j := 0, 0
	for i < len(a) && j < len(b) {
		if a[i].end.cmp(b[j].start) < 0 {
			i++
			continue
		}
		if b[j].end.cmp(a[i].start) < 0 {
			j++
			continue
		}
		lo := a[i].start
		if b[j].start.cmp(lo) > 0 {
			lo = b[j].start
		}
		return addrFromU128(lo, is6), true
	}
	return netip.Addr{}, false
}
