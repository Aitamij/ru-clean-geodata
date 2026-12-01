package geodat

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"strings"
)

// DomainType mirrors Xray-core router.Domain_Type protobuf enum values.
type DomainType uint32

const (
	DomainPlain      DomainType = 0 // keyword:
	DomainRegex      DomainType = 1 // regexp:
	DomainRootDomain DomainType = 2 // domain:
	DomainFull       DomainType = 3 // full:
)

func (t DomainType) Prefix() string {
	switch t {
	case DomainPlain:
		return "keyword:"
	case DomainRegex:
		return "regexp:"
	case DomainRootDomain:
		return "domain:"
	case DomainFull:
		return "full:"
	default:
		return fmt.Sprintf("unknown(%d):", uint32(t))
	}
}

func (t DomainType) String() string {
	return strings.TrimSuffix(t.Prefix(), ":")
}

// Domain represents one entry in a GeoSite category.
type Domain struct {
	Type  DomainType
	Value string
	Attrs [][]byte // raw encoded Attribute submessages preserved verbatim
}

// Format returns the Xray rule syntax representation (e.g. "domain:example.com").
func (d Domain) Format() string {
	return d.Type.Prefix() + d.Value
}

// GeoSite is one category in geosite.dat.
type GeoSite struct {
	CountryCode string
	Domains     []Domain
}

// GeoIP is one category in geoip.dat.
type GeoIP struct {
	CountryCode  string
	CIDRs        []netip.Prefix
	InverseMatch bool
}

// Wire types per protobuf spec.
const (
	wireVarint = 0
	wireBytes  = 2
	wire32Bit  = 5
	wire64Bit  = 1
)

func consumeVarint(b []byte) (uint64, int, error) {
	v, n := binary.Uvarint(b)
	if n == 0 {
		return 0, 0, errors.New("protobuf: truncated varint")
	}
	if n < 0 {
		return 0, 0, errors.New("protobuf: varint overflow")
	}
	return v, n, nil
}

func consumeTag(b []byte) (uint32, uint32, int, error) {
	v, n, err := consumeVarint(b)
	if err != nil {
		return 0, 0, 0, err
	}
	fieldNum := uint32(v >> 3)
	wireType := uint32(v & 7)
	if fieldNum == 0 {
		return 0, 0, 0, errors.New("protobuf: invalid field number 0")
	}
	return fieldNum, wireType, n, nil
}

func consumeBytes(b []byte) ([]byte, int, error) {
	length, n, err := consumeVarint(b)
	if err != nil {
		return nil, 0, err
	}
	if length > uint64(len(b)-n) {
		return nil, 0, errors.New("protobuf: truncated bytes field")
	}
	end := n + int(length)
	return b[n:end], end, nil
}

func skipField(b []byte, wireType uint32) (int, error) {
	switch wireType {
	case wireVarint:
		_, n, err := consumeVarint(b)
		return n, err
	case wire64Bit:
		if len(b) < 8 {
			return 0, errors.New("protobuf: truncated 64-bit field")
		}
		return 8, nil
	case wireBytes:
		_, n, err := consumeBytes(b)
		return n, err
	case wire32Bit:
		if len(b) < 4 {
			return 0, errors.New("protobuf: truncated 32-bit field")
		}
		return 4, nil
	default:
		return 0, fmt.Errorf("protobuf: unsupported wire type %d", wireType)
	}
}

func appendTag(dst []byte, fieldNum, wireType uint32) []byte {
	return binary.AppendUvarint(dst, uint64(fieldNum)<<3|uint64(wireType))
}

func appendVarintField(dst []byte, fieldNum uint32, v uint64) []byte {
	dst = appendTag(dst, fieldNum, wireVarint)
	return binary.AppendUvarint(dst, v)
}

func appendBytesField(dst []byte, fieldNum uint32, val []byte) []byte {
	dst = appendTag(dst, fieldNum, wireBytes)
	dst = binary.AppendUvarint(dst, uint64(len(val)))
	return append(dst, val...)
}

func appendStringField(dst []byte, fieldNum uint32, s string) []byte {
	dst = appendTag(dst, fieldNum, wireBytes)
	dst = binary.AppendUvarint(dst, uint64(len(s)))
	return append(dst, s...)
}

// DecodeGeoSiteList decodes an Xray geosite.dat protobuf blob.
func DecodeGeoSiteList(data []byte) ([]GeoSite, error) {
	var out []GeoSite
	for len(data) > 0 {
		fieldNum, wireType, n, err := consumeTag(data)
		if err != nil {
			return nil, fmt.Errorf("geosite list: %w", err)
		}
		data = data[n:]
		if fieldNum == 1 && wireType == wireBytes {
			raw, m, err := consumeBytes(data)
			if err != nil {
				return nil, fmt.Errorf("geosite entry: %w", err)
			}
			data = data[m:]
			gs, err := decodeGeoSite(raw)
			if err != nil {
				return nil, err
			}
			out = append(out, gs)
		} else {
			m, err := skipField(data, wireType)
			if err != nil {
				return nil, err
			}
			data = data[m:]
		}
	}
	return out, nil
}

func decodeGeoSite(b []byte) (GeoSite, error) {
	var gs GeoSite
	for len(b) > 0 {
		fieldNum, wireType, n, err := consumeTag(b)
		if err != nil {
			return gs, err
		}
		b = b[n:]
		switch {
		case fieldNum == 1 && wireType == wireBytes:
			raw, m, err := consumeBytes(b)
			if err != nil {
				return gs, err
			}
			b = b[m:]
			gs.CountryCode = string(raw)
		case fieldNum == 2 && wireType == wireBytes:
			raw, m, err := consumeBytes(b)
			if err != nil {
				return gs, err
			}
			b = b[m:]
			dom, err := decodeDomain(raw)
			if err != nil {
				return gs, err
			}
			gs.Domains = append(gs.Domains, dom)
		default:
			m, err := skipField(b, wireType)
			if err != nil {
				return gs, err
			}
			b = b[m:]
		}
	}
	return gs, nil
}

func decodeDomain(b []byte) (Domain, error) {
	var d Domain
	for len(b) > 0 {
		fieldNum, wireType, n, err := consumeTag(b)
		if err != nil {
			return d, err
		}
		b = b[n:]
		switch {
		case fieldNum == 1 && wireType == wireVarint:
			v, m, err := consumeVarint(b)
			if err != nil {
				return d, err
			}
			b = b[m:]
			d.Type = DomainType(v)
		case fieldNum == 2 && wireType == wireBytes:
			raw, m, err := consumeBytes(b)
			if err != nil {
				return d, err
			}
			b = b[m:]
			d.Value = string(raw)
		case fieldNum == 3 && wireType == wireBytes:
			raw, m, err := consumeBytes(b)
			if err != nil {
				return d, err
			}
			b = b[m:]
			cp := make([]byte, len(raw))
			copy(cp, raw)
			d.Attrs = append(d.Attrs, cp)
		default:
			m, err := skipField(b, wireType)
			if err != nil {
				return d, err
			}
			b = b[m:]
		}
	}
	return d, nil
}

// EncodeGeoSiteList encodes GeoSite entries into Xray geosite.dat protobuf wire format.
func EncodeGeoSiteList(entries []GeoSite) []byte {
	var out []byte
	var entryBuf []byte
	var domBuf []byte
	for _, gs := range entries {
		entryBuf = entryBuf[:0]
		if gs.CountryCode != "" {
			entryBuf = appendStringField(entryBuf, 1, gs.CountryCode)
		}
		for _, d := range gs.Domains {
			domBuf = domBuf[:0]
			if d.Type != 0 {
				domBuf = appendVarintField(domBuf, 1, uint64(d.Type))
			}
			if d.Value != "" {
				domBuf = appendStringField(domBuf, 2, d.Value)
			}
			for _, attr := range d.Attrs {
				domBuf = appendBytesField(domBuf, 3, attr)
			}
			entryBuf = appendBytesField(entryBuf, 2, domBuf)
		}
		out = appendBytesField(out, 1, entryBuf)
	}
	return out
}

// DecodeGeoIPList decodes an Xray geoip.dat protobuf blob.
func DecodeGeoIPList(data []byte) ([]GeoIP, error) {
	var out []GeoIP
	for len(data) > 0 {
		fieldNum, wireType, n, err := consumeTag(data)
		if err != nil {
			return nil, fmt.Errorf("geoip list: %w", err)
		}
		data = data[n:]
		if fieldNum == 1 && wireType == wireBytes {
			raw, m, err := consumeBytes(data)
			if err != nil {
				return nil, fmt.Errorf("geoip entry: %w", err)
			}
			data = data[m:]
			gi, err := decodeGeoIP(raw)
			if err != nil {
				return nil, err
			}
			out = append(out, gi)
		} else {
			m, err := skipField(data, wireType)
			if err != nil {
				return nil, err
			}
			data = data[m:]
		}
	}
	return out, nil
}

func decodeGeoIP(b []byte) (GeoIP, error) {
	var gi GeoIP
	for len(b) > 0 {
		fieldNum, wireType, n, err := consumeTag(b)
		if err != nil {
			return gi, err
		}
		b = b[n:]
		switch {
		case fieldNum == 1 && wireType == wireBytes:
			raw, m, err := consumeBytes(b)
			if err != nil {
				return gi, err
			}
			b = b[m:]
			gi.CountryCode = string(raw)
		case fieldNum == 2 && wireType == wireBytes:
			raw, m, err := consumeBytes(b)
			if err != nil {
				return gi, err
			}
			b = b[m:]
			pfx, ok, err := decodeCIDR(raw)
			if err != nil {
				return gi, err
			}
			if ok {
				gi.CIDRs = append(gi.CIDRs, pfx)
			}
		case fieldNum == 3 && wireType == wireVarint:
			v, m, err := consumeVarint(b)
			if err != nil {
				return gi, err
			}
			b = b[m:]
			gi.InverseMatch = v != 0
		default:
			m, err := skipField(b, wireType)
			if err != nil {
				return gi, err
			}
			b = b[m:]
		}
	}
	return gi, nil
}

func decodeCIDR(b []byte) (netip.Prefix, bool, error) {
	var ipBytes []byte
	var prefix uint32
	for len(b) > 0 {
		fieldNum, wireType, n, err := consumeTag(b)
		if err != nil {
			return netip.Prefix{}, false, err
		}
		b = b[n:]
		switch {
		case fieldNum == 1 && wireType == wireBytes:
			raw, m, err := consumeBytes(b)
			if err != nil {
				return netip.Prefix{}, false, err
			}
			b = b[m:]
			ipBytes = raw
		case fieldNum == 2 && wireType == wireVarint:
			v, m, err := consumeVarint(b)
			if err != nil {
				return netip.Prefix{}, false, err
			}
			b = b[m:]
			prefix = uint32(v)
		default:
			m, err := skipField(b, wireType)
			if err != nil {
				return netip.Prefix{}, false, err
			}
			b = b[m:]
		}
	}
	addr, ok := netip.AddrFromSlice(ipBytes)
	if !ok {
		return netip.Prefix{}, false, nil
	}
	addr = addr.Unmap()
	if int(prefix) > addr.BitLen() {
		return netip.Prefix{}, false, fmt.Errorf("invalid CIDR prefix %d for %s", prefix, addr)
	}
	return netip.PrefixFrom(addr, int(prefix)).Masked(), true, nil
}

// EncodeGeoIPList encodes GeoIP entries into Xray geoip.dat protobuf wire format.
func EncodeGeoIPList(entries []GeoIP) []byte {
	var out []byte
	var entryBuf []byte
	var cidrBuf []byte
	for _, gi := range entries {
		entryBuf = entryBuf[:0]
		if gi.CountryCode != "" {
			entryBuf = appendStringField(entryBuf, 1, gi.CountryCode)
		}
		for _, pfx := range gi.CIDRs {
			pfx = pfx.Masked()
			cidrBuf = cidrBuf[:0]
			addr := pfx.Addr().Unmap()
			cidrBuf = appendBytesField(cidrBuf, 1, addr.AsSlice())
			if pfx.Bits() != 0 {
				cidrBuf = appendVarintField(cidrBuf, 2, uint64(pfx.Bits()))
			}
			entryBuf = appendBytesField(entryBuf, 2, cidrBuf)
		}
		if gi.InverseMatch {
			entryBuf = appendVarintField(entryBuf, 3, 1)
		}
		out = appendBytesField(out, 1, entryBuf)
	}
	return out
}
