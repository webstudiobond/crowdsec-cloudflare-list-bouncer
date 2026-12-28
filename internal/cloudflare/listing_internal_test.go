package cloudflare

import (
	"net/netip"
	"testing"
)

func TestCanonicalIP(t *testing.T) {
	tests := []struct {
		name   string
		value  string
		want   string
		wantOK bool
	}{
		{name: "ipv4 address", value: "192.0.2.10", want: "192.0.2.10/32", wantOK: true},
		{name: "ipv4 with host prefix", value: "192.0.2.11/32", want: "192.0.2.11/32", wantOK: true},
		{name: "ipv6 address", value: "2001:db8::10", want: "2001:db8::10/128", wantOK: true},
		{name: "ipv6 with host prefix and uppercase hex", value: "2001:DB8::11/128", want: "2001:db8::11/128", wantOK: true},
		{name: "ipv6 uncompressed form", value: "2001:db8:0:0:0:0:0:12", want: "2001:db8::12/128", wantOK: true},
		{name: "ipv4-mapped address is unmapped", value: "::ffff:192.0.2.13", want: "192.0.2.13/32", wantOK: true},
		{name: "ipv4 cidr is masked", value: "192.0.2.21/24", want: "192.0.2.0/24", wantOK: true},
		{name: "wide ipv4 cidr is masked", value: "198.51.100.5/16", want: "198.51.0.0/16", wantOK: true},
		{name: "ipv6 cidr is masked", value: "2001:db8::21/64", want: "2001:db8::/64", wantOK: true},
		{name: "empty value", value: "", wantOK: false},
		{name: "garbage", value: "not-an-ip", wantOK: false},
		{name: "padded value", value: " 192.0.2.30", wantOK: false},
		{name: "cidr with impossible mask", value: "192.0.2.31/33", wantOK: false},
		{name: "cidr with garbage address", value: "garbage/24", wantOK: false},
		{name: "zoned ipv6 address", value: "2001:db8::1%eth0", wantOK: false},
		{name: "zoned ipv6 address with host prefix", value: "2001:db8::1%eth0/128", wantOK: false},
		{name: "zoned documentation range address", value: "2001:db8::3%wlan0", wantOK: false},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, ok := canonicalIP(tc.value)
			if ok != tc.wantOK {
				t.Fatalf("canonicalIP(%q) ok = %v, want %v", tc.value, ok, tc.wantOK)
			}
			if ok && got.String() != tc.want {
				t.Fatalf("canonicalIP(%q) = %q, want %q", tc.value, got.String(), tc.want)
			}
		})
	}
}

func TestSearchTerm(t *testing.T) {
	tests := []struct {
		name   string
		target string
		want   string
	}{
		{name: "ipv4 host is searched as a bare address", target: "203.0.113.9/32", want: "203.0.113.9"},
		{name: "ipv6 host is searched as a bare address", target: "2001:db8::31/128", want: "2001:db8::31"},
		{name: "ipv6 prefix is searched verbatim", target: "2001:db8:1234:5678::/64", want: "2001:db8:1234:5678::/64"},
		{name: "ipv4 cidr is searched verbatim", target: "198.51.100.0/24", want: "198.51.100.0/24"},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			prefix := netip.MustParsePrefix(tc.target)
			if got := searchTerm(prefix); got != tc.want {
				t.Fatalf("searchTerm(%q) = %q, want %q", tc.target, got, tc.want)
			}
		})
	}
}
