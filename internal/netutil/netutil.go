// Package netutil provides IP/CIDR validation, normalization, and deterministic
// prefix merging conforming to Cloudflare IP List API constraints.
package netutil

import (
	"net/netip"
	"slices"
	"strings"
)

const (
	minIPv4PrefixBits    = 8
	maxIPv4PrefixBits    = 32
	minIPv6PrefixBits    = 12
	maxIPv6PrefixBits    = 64
	ipv4MappedPrefixBits = 96
)

var (
	bogonIPv4Prefixes = []netip.Prefix{
		netip.MustParsePrefix("0.0.0.0/8"),
		netip.MustParsePrefix("10.0.0.0/8"),
		netip.MustParsePrefix("100.64.0.0/10"),
		netip.MustParsePrefix("127.0.0.0/8"),
		netip.MustParsePrefix("169.254.0.0/16"),
		netip.MustParsePrefix("172.16.0.0/12"),
		netip.MustParsePrefix("192.168.0.0/16"),
		netip.MustParsePrefix("198.18.0.0/15"),
		netip.MustParsePrefix("224.0.0.0/4"),
		netip.MustParsePrefix("240.0.0.0/4"),
	}

	bogonIPv6Prefixes = []netip.Prefix{
		netip.MustParsePrefix("::/128"),
		netip.MustParsePrefix("::1/128"),
		netip.MustParsePrefix("::ffff:0:0/96"),
		netip.MustParsePrefix("100::/64"),
		netip.MustParsePrefix("fc00::/7"),
		netip.MustParsePrefix("fe80::/10"),
		netip.MustParsePrefix("ff00::/8"),
	}
)

// ParseCanonicalPrefix parses a bare IP or CIDR without trimming whitespace,
// collapsing IPv6 prefixes, or applying bogon filters. It rejects zoned IPv6
// addresses, masks host bits, and unmaps IPv4-in-IPv6 prefixes.
func ParseCanonicalPrefix(value string) (netip.Prefix, bool) {
	var prefix netip.Prefix
	var err error
	if strings.Contains(value, "/") {
		prefix, err = netip.ParsePrefix(value)
	} else {
		var addr netip.Addr
		addr, err = netip.ParseAddr(value)
		if err == nil && addr.Zone() == "" {
			prefix = netip.PrefixFrom(addr, addr.BitLen())
		}
	}
	if err != nil || !prefix.IsValid() {
		return netip.Prefix{}, false
	}
	return canonicalPrefix(prefix), true
}

// NormalizePrefix validates a CrowdSec scope and value, collapses narrow IPv6
// prefixes to /64 for Cloudflare IP Lists, and rejects non-public ranges.
func NormalizePrefix(scope, value string) (netip.Prefix, bool) {
	prefix, ok := parseScopedPrefix(scope, value)
	if !ok {
		return netip.Prefix{}, false
	}

	prefix = collapsedIPv6(canonicalPrefix(prefix))
	if !withinBounds(prefix) || !isPublicPrefix(prefix) {
		return netip.Prefix{}, false
	}
	return prefix, true
}

// FormatPrefix renders a canonical prefix as a bare IPv4 host or CIDR string
// matching Cloudflare IP List API expectations.
func FormatPrefix(prefix netip.Prefix) string {
	if !prefix.IsValid() {
		return ""
	}

	prefix = canonicalPrefix(prefix)
	if prefix.Addr().Is4() && prefix.Bits() == maxIPv4PrefixBits {
		return prefix.Addr().String()
	}
	return prefix.String()
}

// NormalizeIP validates and formats a CrowdSec decision value for Cloudflare lists.
func NormalizeIP(scope, value string) (string, bool) {
	prefix, ok := NormalizePrefix(scope, value)
	if !ok {
		return "", false
	}
	return FormatPrefix(prefix), true
}

func parseScopedPrefix(scope, value string) (netip.Prefix, bool) {
	trimmed := strings.TrimSpace(value)
	if trimmed == "" {
		return netip.Prefix{}, false
	}

	switch {
	case strings.EqualFold(scope, "Ip"):
		addr, err := netip.ParseAddr(trimmed)
		if err != nil || addr.Zone() != "" {
			return netip.Prefix{}, false
		}
		return netip.PrefixFrom(addr, addr.BitLen()), true
	case strings.EqualFold(scope, "Range"):
		prefix, err := netip.ParsePrefix(trimmed)
		if err != nil {
			return netip.Prefix{}, false
		}
		return prefix, true
	default:
		return netip.Prefix{}, false
	}
}

func canonicalPrefix(prefix netip.Prefix) netip.Prefix {
	if !prefix.IsValid() {
		return netip.Prefix{}
	}

	prefix = prefix.Masked()
	if prefix.Addr().Is4In6() && prefix.Bits() >= ipv4MappedPrefixBits {
		return netip.PrefixFrom(prefix.Addr().Unmap(), prefix.Bits()-ipv4MappedPrefixBits)
	}
	return prefix
}

func collapsedIPv6(prefix netip.Prefix) netip.Prefix {
	if prefix.Addr().Is4() || prefix.Bits() <= maxIPv6PrefixBits {
		return prefix
	}
	return netip.PrefixFrom(prefix.Addr(), maxIPv6PrefixBits).Masked()
}

func withinBounds(prefix netip.Prefix) bool {
	if prefix.Addr().Is4() {
		return prefix.Bits() >= minIPv4PrefixBits && prefix.Bits() <= maxIPv4PrefixBits
	}
	return prefix.Bits() >= minIPv6PrefixBits && prefix.Bits() <= maxIPv6PrefixBits
}

func isPublicPrefix(prefix netip.Prefix) bool {
	ranges := bogonIPv6Prefixes
	if prefix.Addr().Is4() {
		ranges = bogonIPv4Prefixes
	}
	return !slices.ContainsFunc(ranges, prefix.Overlaps)
}
