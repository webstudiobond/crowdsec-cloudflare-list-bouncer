package netutil_test

import (
	"fmt"
	"net/netip"
	"slices"
	"testing"

	"github.com/webstudiobond/crowdsec-cloudflare-list-bouncer/internal/netutil"
)

func entry(cidr string, priority, metadata int) netutil.PrefixEntry {
	return netutil.PrefixEntry{Prefix: netip.MustParsePrefix(cidr), Priority: priority, Metadata: metadata}
}

func describe(entries []netutil.PrefixEntry) []string {
	summary := make([]string, 0, len(entries))
	for _, item := range entries {
		summary = append(summary, fmt.Sprintf("%s p=%d m=%d", item.Prefix.String(), item.Priority, item.Metadata))
	}
	return summary
}

func assertCanonicalAscending(t *testing.T, entries []netutil.PrefixEntry) {
	t.Helper()

	for i, item := range entries {
		if !item.Prefix.IsValid() || item.Prefix != item.Prefix.Masked() || item.Prefix.Addr().Is4In6() {
			t.Fatalf("entry %d = %s, want a valid canonical unmapped prefix", i, item.Prefix)
		}
		if i == 0 {
			continue
		}
		previous := entries[i-1]
		if previous.Prefix.Addr().Compare(item.Prefix.Addr()) >= 0 || previous.Prefix.Contains(item.Prefix.Addr()) {
			t.Fatalf("entries %d and %d (%s, %s) overlap or are out of order", i-1, i, previous.Prefix, item.Prefix)
		}
	}
}

func assertMerged(t *testing.T, input []netutil.PrefixEntry, mergeSiblings bool, want []string) {
	t.Helper()

	got := netutil.MergePrefixes(input, mergeSiblings)
	assertCanonicalAscending(t, got)
	if summary := describe(got); !slices.Equal(summary, want) {
		t.Errorf("MergePrefixes(mergeSiblings=%v) = %v, want %v", mergeSiblings, summary, want)
	}
}

func TestMergePrefixes_SubsumptionOnly(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name  string
		input []netutil.PrefixEntry
		want  []string
	}{
		{
			name:  "covered entry hands its priority and metadata to the coverer",
			input: []netutil.PrefixEntry{entry("192.0.2.0/24", 5, 1), entry("192.0.2.9/32", 1, 2)},
			want:  []string{"192.0.2.0/24 p=1 m=2"},
		},
		{
			name:  "equal priority keeps the coverer metadata",
			input: []netutil.PrefixEntry{entry("192.0.2.16/30", 3, 1), entry("192.0.2.17/32", 3, 2)},
			want:  []string{"192.0.2.16/30 p=3 m=1"},
		},
		{
			name:  "lower priority coverer keeps its own metadata",
			input: []netutil.PrefixEntry{entry("203.0.113.0/24", 1, 1), entry("203.0.113.9/32", 4, 2)},
			want:  []string{"203.0.113.0/24 p=1 m=1"},
		},
		{
			name:  "nested chain propagates the best priority to the widest entry",
			input: []netutil.PrefixEntry{entry("198.51.100.0/16", 9, 1), entry("198.51.100.0/24", 5, 2), entry("198.51.100.9/32", 1, 3)},
			want:  []string{"198.51.0.0/16 p=1 m=3"},
		},
		{
			name:  "siblings stay separate when merging is disabled",
			input: []netutil.PrefixEntry{entry("203.0.113.0/32", 1, 1), entry("203.0.113.1/32", 1, 2)},
			want:  []string{"203.0.113.0/32 p=1 m=1", "203.0.113.1/32 p=1 m=2"},
		},
		{
			name:  "unsorted input comes out sorted",
			input: []netutil.PrefixEntry{entry("198.51.100.0/24", 1, 3), entry("192.0.2.0/24", 1, 1), entry("203.0.113.0/24", 1, 2)},
			want:  []string{"192.0.2.0/24 p=1 m=1", "198.51.100.0/24 p=1 m=3", "203.0.113.0/24 p=1 m=2"},
		},
		{
			name:  "duplicates keep the best priority",
			input: []netutil.PrefixEntry{entry("192.0.2.0/24", 7, 1), entry("192.0.2.0/24", 2, 2)},
			want:  []string{"192.0.2.0/24 p=2 m=2"},
		},
		{
			name:  "equal duplicates resolve deterministically by metadata",
			input: []netutil.PrefixEntry{entry("192.0.2.0/24", 3, 5), entry("192.0.2.0/24", 3, 4)},
			want:  []string{"192.0.2.0/24 p=3 m=4"},
		},
		{
			name:  "invalid prefixes are dropped",
			input: []netutil.PrefixEntry{{Priority: 1, Metadata: 9}, entry("192.0.2.0/24", 2, 1)},
			want:  []string{"192.0.2.0/24 p=2 m=1"},
		},
		{
			name:  "host bits are masked before comparing",
			input: []netutil.PrefixEntry{entry("198.51.100.7/24", 1, 1), entry("198.51.100.0/24", 1, 2)},
			want:  []string{"198.51.100.0/24 p=1 m=1"},
		},
		{
			name:  "mapped prefixes are unmapped before comparing",
			input: []netutil.PrefixEntry{entry("::ffff:198.51.100.0/120", 1, 1), entry("198.51.100.0/24", 1, 2)},
			want:  []string{"198.51.100.0/24 p=1 m=1"},
		},
		{
			name:  "families are merged independently",
			input: []netutil.PrefixEntry{entry("2001:db8::/64", 1, 2), entry("192.0.2.0/24", 1, 1)},
			want:  []string{"192.0.2.0/24 p=1 m=1", "2001:db8::/64 p=1 m=2"},
		},
		{
			name:  "non-public entries are trusted as given",
			input: []netutil.PrefixEntry{entry("10.0.0.0/8", 1, 1), entry("10.1.0.0/16", 2, 2)},
			want:  []string{"10.0.0.0/8 p=1 m=1"},
		},
		{
			name:  "empty input",
			input: []netutil.PrefixEntry{},
			want:  []string{},
		},
		{
			name: "nil input",
			want: []string{},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			assertMerged(t, tc.input, false, tc.want)
		})
	}
}

func TestMergePrefixes_SiblingMerging(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name  string
		input []netutil.PrefixEntry
		want  []string
	}{
		{
			name:  "four host routes fold into a 30",
			input: []netutil.PrefixEntry{entry("192.0.2.0/32", 9, 1), entry("192.0.2.1/32", 3, 2), entry("192.0.2.2/32", 7, 3), entry("192.0.2.3/32", 5, 4)},
			want:  []string{"192.0.2.0/30 p=3 m=2"},
		},
		{
			name:  "eight unsorted host routes fold into a 29 carrying the best priority",
			input: []netutil.PrefixEntry{entry("192.0.2.3/32", 9, 1), entry("192.0.2.0/32", 3, 2), entry("192.0.2.7/32", 7, 3), entry("192.0.2.1/32", 5, 4), entry("192.0.2.6/32", 1, 5), entry("192.0.2.4/32", 8, 6), entry("192.0.2.2/32", 2, 7), entry("192.0.2.5/32", 6, 8)},
			want:  []string{"192.0.2.0/29 p=1 m=5"},
		},
		{
			name:  "a merged parent absorbs the entries that follow",
			input: []netutil.PrefixEntry{entry("192.0.2.0/32", 1, 1), entry("192.0.2.1/32", 1, 2), entry("192.0.2.1/32", 3, 3)},
			want:  []string{"192.0.2.0/31 p=1 m=1"},
		},
		{
			name:  "two ipv6 blocks fold into a 63",
			input: []netutil.PrefixEntry{entry("2001:db8:0:1::/64", 2, 2), entry("2001:db8::/64", 1, 1)},
			want:  []string{"2001:db8::/63 p=1 m=1"},
		},
		{
			name:  "unaligned neighbours stay separate",
			input: []netutil.PrefixEntry{entry("192.0.2.1/32", 1, 1), entry("192.0.2.2/32", 1, 2)},
			want:  []string{"192.0.2.1/32 p=1 m=1", "192.0.2.2/32 p=1 m=2"},
		},
		{
			name:  "merging stops at unaligned 31 pairs",
			input: []netutil.PrefixEntry{entry("192.0.2.8/32", 1, 1), entry("192.0.2.9/32", 1, 2), entry("192.0.2.12/32", 1, 3), entry("192.0.2.13/32", 1, 4)},
			want:  []string{"192.0.2.8/31 p=1 m=1", "192.0.2.12/31 p=1 m=3"},
		},
		{
			name:  "different lengths never merge as siblings",
			input: []netutil.PrefixEntry{entry("192.0.2.0/32", 1, 1), entry("192.0.2.0/31", 1, 2)},
			want:  []string{"192.0.2.0/31 p=1 m=2"},
		},
		{
			name:  "merging never goes wider than an ipv4 8",
			input: []netutil.PrefixEntry{entry("12.0.0.0/8", 1, 1), entry("13.0.0.0/8", 1, 2)},
			want:  []string{"12.0.0.0/8 p=1 m=1", "13.0.0.0/8 p=1 m=2"},
		},
		{
			name:  "merging never goes wider than an ipv6 12",
			input: []netutil.PrefixEntry{entry("2000::/12", 1, 1), entry("3000::/12", 1, 2)},
			want:  []string{"2000::/12 p=1 m=1", "3000::/12 p=1 m=2"},
		},
		{
			name:  "parent overlapping an ipv4 bogon is refused",
			input: []netutil.PrefixEntry{entry("127.0.0.0/32", 1, 1), entry("127.0.0.1/32", 1, 2)},
			want:  []string{"127.0.0.0/32 p=1 m=1", "127.0.0.1/32 p=1 m=2"},
		},
		{
			name:  "parent overlapping an ipv6 bogon is refused",
			input: []netutil.PrefixEntry{entry("100::/65", 1, 1), entry("100::8000:0:0:0/65", 1, 2)},
			want:  []string{"100::/65 p=1 m=1", "100::8000:0:0:0/65 p=1 m=2"},
		},
		{
			name:  "overlong ipv6 entries never merge",
			input: []netutil.PrefixEntry{entry("::/128", 1, 1), entry("::1/128", 1, 2)},
			want:  []string{"::/128 p=1 m=1", "::1/128 p=1 m=2"},
		},
		{
			name:  "priority tie keeps the lower sibling metadata",
			input: []netutil.PrefixEntry{entry("192.0.2.0/32", 2, 7), entry("192.0.2.1/32", 2, 3)},
			want:  []string{"192.0.2.0/31 p=2 m=7"},
		},
		{
			name:  "subsumption still runs with merging enabled",
			input: []netutil.PrefixEntry{entry("198.51.100.0/24", 5, 1), entry("198.51.100.9/32", 1, 2), entry("203.0.113.0/32", 1, 3), entry("203.0.113.1/32", 1, 4)},
			want:  []string{"198.51.100.0/24 p=1 m=2", "203.0.113.0/31 p=1 m=3"},
		},
		{
			name:  "families never merge with each other",
			input: []netutil.PrefixEntry{entry("192.0.2.0/32", 1, 1), entry("2001:db8::/32", 1, 2)},
			want:  []string{"192.0.2.0/32 p=1 m=1", "2001:db8::/32 p=1 m=2"},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			assertMerged(t, tc.input, true, tc.want)
		})
	}
}

func TestMergePrefixes_InPlace(t *testing.T) {
	entries := make([]netutil.PrefixEntry, 0, 8)
	entries = append(entries, entry("192.0.2.0/32", 1, 1), entry("192.0.2.1/32", 1, 2), netutil.PrefixEntry{Priority: 1, Metadata: 9}, entry("192.0.2.4/32", 2, 3))
	base := &entries[0]
	capacity := cap(entries)

	got := netutil.MergePrefixes(entries, true)
	if len(got) != 2 {
		t.Fatalf("MergePrefixes() = %v, want two survivors", describe(got))
	}
	if &got[0] != base || cap(got) != capacity {
		t.Errorf("MergePrefixes() base = %p, cap = %d, want the original backing array (base %p, cap %d)", &got[0], cap(got), base, capacity)
	}
	want := []string{"192.0.2.0/31 p=1 m=1", "192.0.2.4/32 p=2 m=3"}
	if summary := describe(got); !slices.Equal(summary, want) {
		t.Errorf("MergePrefixes() = %v, want %v", summary, want)
	}
}

func TestMergePrefixes_AllocationFree(t *testing.T) {
	template := make([]netutil.PrefixEntry, 0, 2048)
	for i := range 1024 {
		base := netip.AddrFrom4([4]byte{198, 51, byte(100 + i>>8), byte(i << 1)})
		template = append(template,
			netutil.PrefixEntry{Prefix: netip.PrefixFrom(base, 32), Priority: i % 7, Metadata: i * 2},
			netutil.PrefixEntry{Prefix: netip.PrefixFrom(base.Next(), 32), Priority: i % 5, Metadata: i*2 + 1},
		)
	}
	buffer := make([]netutil.PrefixEntry, len(template))

	var got []netutil.PrefixEntry
	allocations := testing.AllocsPerRun(20, func() {
		copy(buffer, template)
		got = netutil.MergePrefixes(buffer, true)
	})
	if allocations != 0 {
		t.Errorf("MergePrefixes() allocations per run = %v, want 0", allocations)
	}
	if len(got) != 1 || got[0].Prefix != netip.MustParsePrefix("198.51.100.0/22") {
		t.Errorf("MergePrefixes() = %v, want a single /22 covering every host route", describe(got))
	}
}
