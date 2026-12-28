package cloudflare

import (
	"net/netip"
	"testing"
)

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
