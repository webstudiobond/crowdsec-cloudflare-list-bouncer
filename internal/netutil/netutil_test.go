package netutil_test

import (
	"net/netip"
	"testing"

	"github.com/webstudiobond/crowdsec-cloudflare-list-bouncer/internal/netutil"
)

func TestNormalizePrefix_Address(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name   string
		value  string
		want   string
		wantOk bool
	}{
		{
			name:   "ipv4 address keeps its host prefix",
			value:  "192.0.2.21",
			want:   "192.0.2.21/32",
			wantOk: true,
		},
		{
			name:   "ipv6 address collapses to 64",
			value:  "2001:db8:5678::9",
			want:   "2001:db8:5678::/64",
			wantOk: true,
		},
		{
			name:   "uppercase ipv6 hex is normalized",
			value:  "2001:DB8::A",
			want:   "2001:db8::/64",
			wantOk: true,
		},
		{
			name:   "uncompressed ipv6 is normalized",
			value:  "2001:0db8:0000:0000:0000:0000:0000:0001",
			want:   "2001:db8::/64",
			wantOk: true,
		},
		{
			name:   "surrounding whitespace is trimmed",
			value:  "  198.51.100.6 ",
			want:   "198.51.100.6/32",
			wantOk: true,
		},
		{
			name:   "cidr given to the address scope",
			value:  "10.0.0.0/24",
			want:   "",
			wantOk: false,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			var want netip.Prefix
			if tc.want != "" {
				want = netip.MustParsePrefix(tc.want)
			}
			got, ok := netutil.NormalizePrefix("Ip", tc.value)
			if ok != tc.wantOk || got != want {
				t.Errorf("NormalizePrefix(Ip, %q) = %s, %v, want %s, %v", tc.value, got, ok, want, tc.wantOk)
			}
		})
	}
}

func TestNormalizePrefix_Range(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name   string
		value  string
		want   string
		wantOk bool
	}{
		{
			name:   "ipv4 32 range keeps the host form",
			value:  "203.0.113.7/32",
			want:   "203.0.113.7/32",
			wantOk: true,
		},
		{
			name:   "ipv4 host bits are masked",
			value:  "198.51.100.77/26",
			want:   "198.51.100.64/26",
			wantOk: true,
		},
		{
			name:   "uppercase ipv6 range is normalized and masked",
			value:  "2001:DB8:1234::/44",
			want:   "2001:db8:1230::/44",
			wantOk: true,
		},
		{
			name:   "narrow ipv6 range collapses to 64",
			value:  "2001:db8:aaaa:bbbb:5678::/72",
			want:   "2001:db8:aaaa:bbbb::/64",
			wantOk: true,
		},
		{
			name:   "ipv6 host range collapses to 64",
			value:  "2001:db8:aaaa:bbbb::7/128",
			want:   "2001:db8:aaaa:bbbb::/64",
			wantOk: true,
		},
		{
			name:   "ipv4 mapped block becomes ipv4",
			value:  "::ffff:198.51.100.9/120",
			want:   "198.51.100.0/24",
			wantOk: true,
		},
		{
			name:   "zoned ipv6 range is rejected",
			value:  "2001:db8::1%eth0/64",
			want:   "",
			wantOk: false,
		},
		{
			name:   "address given to the range scope",
			value:  "192.0.2.10",
			want:   "",
			wantOk: false,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			var want netip.Prefix
			if tc.want != "" {
				want = netip.MustParsePrefix(tc.want)
			}
			got, ok := netutil.NormalizePrefix("Range", tc.value)
			if ok != tc.wantOk || got != want {
				t.Errorf("NormalizePrefix(Range, %q) = %s, %v, want %s, %v", tc.value, got, ok, want, tc.wantOk)
			}
		})
	}
}

func TestNormalizePrefix_LengthBounds(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name   string
		value  string
		want   string
		wantOk bool
	}{
		{
			name:   "ipv4 7 block is too wide",
			value:  "12.0.0.0/7",
			want:   "",
			wantOk: false,
		},
		{
			name:   "ipv6 11 block is too wide",
			value:  "2000::/11",
			want:   "",
			wantOk: false,
		},
		{
			name:   "ipv6 12 block is the widest accepted and gets masked",
			value:  "2001::/12",
			want:   "2000::/12",
			wantOk: true,
		},
		{
			name:   "ipv6 64 block is the narrowest accepted",
			value:  "2001:db8:ffff::/64",
			want:   "2001:db8:ffff::/64",
			wantOk: true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			var want netip.Prefix
			if tc.want != "" {
				want = netip.MustParsePrefix(tc.want)
			}
			got, ok := netutil.NormalizePrefix("Range", tc.value)
			if ok != tc.wantOk || got != want {
				t.Errorf("NormalizePrefix(Range, %q) = %s, %v, want %s, %v", tc.value, got, ok, want, tc.wantOk)
			}
		})
	}
}

func TestNormalizePrefix_RejectsBogons(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		cidr    string
		address string
	}{
		{name: "this network", cidr: "0.0.0.0/8", address: "0.0.0.0"},
		{name: "private class a", cidr: "10.0.0.0/8", address: "10.1.2.3"},
		{name: "carrier grade nat", cidr: "100.64.0.0/10", address: "100.100.1.1"},
		{name: "loopback", cidr: "127.0.0.0/8", address: "127.0.0.1"},
		{name: "link local", cidr: "169.254.0.0/16", address: "169.254.1.1"},
		{name: "private class b", cidr: "172.16.0.0/12", address: "172.31.255.1"},
		{name: "private class c", cidr: "192.168.0.0/16", address: "192.168.1.1"},
		{name: "benchmarking", cidr: "198.18.0.0/15", address: "198.19.1.1"},
		{name: "multicast", cidr: "224.0.0.0/4", address: "239.1.1.1"},
		{name: "reserved and broadcast", cidr: "240.0.0.0/4", address: "255.255.255.255"},
		{name: "unspecified host", cidr: "::/128", address: "::"},
		{name: "ipv6 loopback", cidr: "::1/128", address: "::1"},
		{name: "ipv4 mapped block", cidr: "::ffff:0:0/96", address: "::ffff:192.168.0.9"},
		{name: "discard only", cidr: "100::/64", address: "100::1"},
		{name: "unique local", cidr: "fc00::/7", address: "fd12:3456::1"},
		{name: "ipv6 link local", cidr: "fe80::/10", address: "febf::1"},
		{name: "ipv6 multicast", cidr: "ff00::/8", address: "ff02::1"},
		{name: "narrow range collapsing into the unspecified block", cidr: "0:0:0:0:0:0:0:5/65"},
		{name: "mapped range below the mapped boundary collapsing into the unspecified block", cidr: "::ffff:0:0/95"},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			if prefix, ok := netutil.NormalizePrefix("Range", tc.cidr); ok || prefix.IsValid() {
				t.Errorf("NormalizePrefix(Range, %q) = %s, %v, want rejection", tc.cidr, prefix, ok)
			}
			if tc.address == "" {
				return
			}
			if _, ok := netutil.NormalizePrefix("Ip", tc.address); ok {
				t.Errorf("NormalizePrefix(Ip, %q) accepted, want rejection", tc.address)
			}
		})
	}
}

func TestNormalizePrefix_PublicRangeBoundaries(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name   string
		value  string
		want   string
		wantOk bool
	}{
		{
			name:   "block after private class a",
			value:  "11.128.0.0/9",
			want:   "11.128.0.0/9",
			wantOk: true,
		},
		{
			name:   "block after carrier grade nat",
			value:  "100.128.0.0/10",
			want:   "100.128.0.0/10",
			wantOk: true,
		},
		{
			name:   "block after link local",
			value:  "169.255.0.0/16",
			want:   "169.255.0.0/16",
			wantOk: true,
		},
		{
			name:   "block after private class b",
			value:  "172.32.0.0/12",
			want:   "172.32.0.0/12",
			wantOk: true,
		},
		{
			name:   "block after private class c",
			value:  "192.169.0.0/16",
			want:   "192.169.0.0/16",
			wantOk: true,
		},
		{
			name:   "block after benchmarking",
			value:  "198.20.0.0/15",
			want:   "198.20.0.0/15",
			wantOk: true,
		},
		{
			name:   "block after discard only",
			value:  "101::/64",
			want:   "101::/64",
			wantOk: true,
		},
		{
			name:   "block before unique local",
			value:  "fbff::/16",
			want:   "fbff::/16",
			wantOk: true,
		},
		{
			name:   "block between unique local and link local",
			value:  "fe00::/15",
			want:   "fe00::/15",
			wantOk: true,
		},
		{
			name:   "documentation range 192.0.2 is not a bogon",
			value:  "192.0.2.99/24",
			want:   "192.0.2.0/24",
			wantOk: true,
		},
		{
			name:   "documentation range 198.51.100 is not a bogon",
			value:  "198.51.100.99/24",
			want:   "198.51.100.0/24",
			wantOk: true,
		},
		{
			name:   "documentation range 203.0.113 is not a bogon",
			value:  "203.0.113.99/24",
			want:   "203.0.113.0/24",
			wantOk: true,
		},
		{
			name:   "documentation ipv6 range is not a bogon",
			value:  "2001:db8:ffff::/48",
			want:   "2001:db8:ffff::/48",
			wantOk: true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			got, ok := netutil.NormalizePrefix("Range", tc.value)
			if ok != tc.wantOk || got != netip.MustParsePrefix(tc.want) {
				t.Errorf("NormalizePrefix(Range, %q) = %s, %v, want %s, %v", tc.value, got, ok, tc.want, tc.wantOk)
			}
		})
	}
}

func TestNormalizePrefix_PublicAddressBoundaries(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name   string
		value  string
		want   string
		wantOk bool
	}{
		{
			name:   "address before carrier grade nat",
			value:  "100.63.255.255",
			want:   "100.63.255.255/32",
			wantOk: true,
		},
		{
			name:   "address before multicast",
			value:  "223.255.255.255",
			want:   "223.255.255.255/32",
			wantOk: true,
		},
		{
			name:   "address before ipv6 multicast",
			value:  "feff::1",
			want:   "feff::/64",
			wantOk: true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			got, ok := netutil.NormalizePrefix("Ip", tc.value)
			if ok != tc.wantOk || got != netip.MustParsePrefix(tc.want) {
				t.Errorf("NormalizePrefix(Ip, %q) = %s, %v, want %s, %v", tc.value, got, ok, tc.want, tc.wantOk)
			}
		})
	}
}

func TestNormalizeSingleIP(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name   string
		value  string
		want   string
		wantOk bool
	}{
		{
			name:   "valid ipv4 address",
			value:  "192.0.2.1",
			want:   "192.0.2.1",
			wantOk: true,
		},
		{
			name:   "valid ipv6 address with normalization to 64",
			value:  "2001:db8:abcd:1234::1",
			want:   "2001:db8:abcd:1234::/64",
			wantOk: true,
		},
		{
			name:   "ipv4 mapped address becomes ipv4",
			value:  "::ffff:203.0.113.4",
			want:   "203.0.113.4",
			wantOk: true,
		},
		{
			name:   "zoned ipv6 address is rejected",
			value:  "2001:db8::1%eth0",
			want:   "",
			wantOk: false,
		},
		{
			name:   "invalid ip format",
			value:  "999.999.999.999",
			want:   "",
			wantOk: false,
		},
		{
			name:   "empty ip string",
			value:  "   ",
			want:   "",
			wantOk: false,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			got, ok := netutil.NormalizeIP("Ip", tc.value)
			if ok != tc.wantOk {
				t.Fatalf("NormalizeIP(Ip, %q) ok = %v, wantOk = %v", tc.value, ok, tc.wantOk)
			}
			if got != tc.want {
				t.Errorf("NormalizeIP(Ip, %q) = %q, want = %q", tc.value, got, tc.want)
			}
		})
	}
}

func TestNormalizeCIDR(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name   string
		value  string
		want   string
		wantOk bool
	}{
		{
			name:   "valid ipv4 24 block",
			value:  "192.0.2.10/24",
			want:   "192.0.2.0/24",
			wantOk: true,
		},
		{
			name:   "valid ipv4 16 block boundary",
			value:  "198.51.100.5/16",
			want:   "198.51.0.0/16",
			wantOk: true,
		},
		{
			name:   "wide ipv4 8 block is accepted",
			value:  "12.0.0.0/8",
			want:   "12.0.0.0/8",
			wantOk: true,
		},
		{
			name:   "private range is rejected",
			value:  "10.0.0.0/8",
			want:   "",
			wantOk: false,
		},
		{
			name:   "valid ipv6 64 block",
			value:  "2001:db8:1234:5678::5/64",
			want:   "2001:db8:1234:5678::/64",
			wantOk: true,
		},
		{
			name:   "wide ipv6 32 block is accepted",
			value:  "2001:db8::/32",
			want:   "2001:db8::/32",
			wantOk: true,
		},
		{
			name:   "narrow ipv6 block collapses to 64",
			value:  "2001:db8:abcd:1234:5678::/72",
			want:   "2001:db8:abcd:1234::/64",
			wantOk: true,
		},
		{
			name:   "ipv4 mapped block becomes ipv4",
			value:  "::ffff:203.0.113.9/120",
			want:   "203.0.113.0/24",
			wantOk: true,
		},
		{
			name:   "malformed cidr string",
			value:  "invalid/prefix",
			want:   "",
			wantOk: false,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			got, ok := netutil.NormalizeIP("Range", tc.value)
			if ok != tc.wantOk {
				t.Fatalf("NormalizeIP(Range, %q) ok = %v, wantOk = %v", tc.value, ok, tc.wantOk)
			}
			if got != tc.want {
				t.Errorf("NormalizeIP(Range, %q) = %q, want = %q", tc.value, got, tc.want)
			}
		})
	}
}

func TestNormalizeUnsupportedScopes(t *testing.T) {
	t.Parallel()

	unsupportedScopes := []string{"Country", "AS", "User", "Session"}
	for _, scope := range unsupportedScopes {
		t.Run(scope, func(t *testing.T) {
			t.Parallel()

			got, ok := netutil.NormalizeIP(scope, "192.0.2.1")
			if ok {
				t.Errorf("NormalizeIP(%q) expected ok = false, got true with value %q", scope, got)
			}
		})
	}
}

func TestFormatPrefix(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name   string
		prefix netip.Prefix
		want   string
	}{
		{
			name:   "single ipv4 is rendered bare",
			prefix: netip.MustParsePrefix("198.51.100.2/32"),
			want:   "198.51.100.2",
		},
		{
			name:   "ipv4 cidr keeps its mask",
			prefix: netip.MustParsePrefix("198.51.100.0/26"),
			want:   "198.51.100.0/26",
		},
		{
			name:   "ipv6 cidr is rendered as is",
			prefix: netip.MustParsePrefix("2001:db8:1234::/46"),
			want:   "2001:db8:1234::/46",
		},
		{
			name:   "mapped prefix is rendered as ipv4",
			prefix: netip.MustParsePrefix("::ffff:198.51.100.2/128"),
			want:   "198.51.100.2",
		},
		{
			name:   "host bits are masked",
			prefix: netip.MustParsePrefix("192.0.2.200/25"),
			want:   "192.0.2.128/25",
		},
		{
			name:   "ipv6 host prefix is not collapsed by the formatter",
			prefix: netip.MustParsePrefix("2001:db8::2/128"),
			want:   "2001:db8::2/128",
		},
		{
			name:   "invalid prefix renders empty",
			prefix: netip.Prefix{},
			want:   "",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			if got := netutil.FormatPrefix(tc.prefix); got != tc.want {
				t.Errorf("FormatPrefix(%s) = %q, want %q", tc.prefix, got, tc.want)
			}
		})
	}
}

func TestNormalizeIP_MatchesPrefixFormatting(t *testing.T) {
	t.Parallel()

	addresses := []string{"192.0.2.31", "2001:db8:aaaa::1", "::ffff:198.51.100.31", "2001:db8::1%eth0"}
	ranges := []string{"198.51.100.0/25", "2001:db8:1234::/47", "::ffff:203.0.113.0/120", "10.0.0.0/16"}
	for scope, values := range map[string][]string{"Ip": addresses, "Range": ranges} {
		for _, value := range values {
			got, gotOK := netutil.NormalizeIP(scope, value)
			prefix, prefixOK := netutil.NormalizePrefix(scope, value)
			if gotOK != prefixOK || got != netutil.FormatPrefix(prefix) {
				t.Errorf("NormalizeIP(%q, %q) = (%q, %v), want (%q, %v) from NormalizePrefix and FormatPrefix",
					scope, value, got, gotOK, netutil.FormatPrefix(prefix), prefixOK)
			}
			if !prefixOK && (got != "" || prefix.IsValid()) {
				t.Errorf("NormalizePrefix(%q, %q) = %s, %v, want a zero prefix on rejection", scope, value, prefix, prefixOK)
			}
		}
	}
}

func TestParseCanonicalPrefix(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name   string
		value  string
		want   string
		wantOK bool
	}{
		{name: "ipv4 address", value: "192.0.2.10", want: "192.0.2.10/32", wantOK: true},
		{name: "ipv4 with host prefix", value: "192.0.2.11/32", want: "192.0.2.11/32", wantOK: true},
		{name: "private ipv4 allowed without bogon filter", value: "10.0.0.1", want: "10.0.0.1/32", wantOK: true},
		{name: "ipv6 address preserved as /128", value: "2001:db8::10", want: "2001:db8::10/128", wantOK: true},
		{name: "ipv6 uppercase host prefix", value: "2001:DB8::11/128", want: "2001:db8::11/128", wantOK: true},
		{name: "ipv6 uncompressed form", value: "2001:db8:0:0:0:0:0:12", want: "2001:db8::12/128", wantOK: true},
		{name: "ipv4-mapped address unmapped", value: "::ffff:192.0.2.13", want: "192.0.2.13/32", wantOK: true},
		{name: "ipv4-mapped cidr unmapped", value: "::ffff:198.51.100.0/121", want: "198.51.100.0/25", wantOK: true},
		{name: "ipv4 cidr masked", value: "203.0.113.21/26", want: "203.0.113.0/26", wantOK: true},
		{name: "ipv6 cidr masked", value: "2001:db8:2::21/64", want: "2001:db8:2::/64", wantOK: true},
		{name: "empty value", value: "", wantOK: false},
		{name: "garbage", value: "not-an-ip", wantOK: false},
		{name: "padded value rejected", value: " 192.0.2.30", wantOK: false},
		{name: "impossible mask rejected", value: "192.0.2.31/33", wantOK: false},
		{name: "zoned ipv6 address rejected", value: "2001:db8::9%eth0", wantOK: false},
		{name: "zoned ipv6 prefix rejected", value: "2001:db8::9%eth0/128", wantOK: false},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			got, ok := netutil.ParseCanonicalPrefix(tc.value)
			if ok != tc.wantOK {
				t.Fatalf("ParseCanonicalPrefix(%q) ok = %v, want %v", tc.value, ok, tc.wantOK)
			}
			if ok && got.String() != tc.want {
				t.Fatalf("ParseCanonicalPrefix(%q) = %q, want %q", tc.value, got.String(), tc.want)
			}
		})
	}
}
