package netutil

import (
	"cmp"
	"net/netip"
	"slices"
)

// PrefixEntry represents a blocked prefix for compact in-place merging; lower
// Priority wins and carries its opaque caller-owned Metadata across merges.
type PrefixEntry struct {
	Prefix   netip.Prefix
	Priority int
	Metadata int
}

// MergePrefixes drops invalid entries and collapses covered prefixes in place.
// When mergeSiblings is true, aligned adjacent pairs are also folded without
// exceeding Cloudflare /8 or /12 bounds or overlapping non-public ranges.
func MergePrefixes(entries []PrefixEntry, mergeSiblings bool) []PrefixEntry {
	valid := entries[:0]
	for _, entry := range entries {
		entry.Prefix = canonicalPrefix(entry.Prefix)
		if entry.Prefix.IsValid() {
			valid = append(valid, entry)
		}
	}

	slices.SortFunc(valid, compareEntries)

	kept := valid[:0]
	for _, entry := range valid {
		if len(kept) > 0 && kept[len(kept)-1].Prefix.Contains(entry.Prefix.Addr()) {
			absorbEntry(&kept[len(kept)-1], entry)
			continue
		}
		kept = append(kept, entry)
		if mergeSiblings {
			kept = mergeSiblingTail(kept)
		}
	}
	return kept
}

func compareEntries(a, b PrefixEntry) int {
	return cmp.Or(
		a.Prefix.Addr().Compare(b.Prefix.Addr()),
		cmp.Compare(a.Prefix.Bits(), b.Prefix.Bits()),
		cmp.Compare(a.Priority, b.Priority),
		cmp.Compare(a.Metadata, b.Metadata),
	)
}

func absorbEntry(survivor *PrefixEntry, dropped PrefixEntry) {
	if dropped.Priority < survivor.Priority {
		survivor.Priority = dropped.Priority
		survivor.Metadata = dropped.Metadata
	}
}

func mergeSiblingTail(kept []PrefixEntry) []PrefixEntry {
	for len(kept) > 1 {
		parent, ok := siblingParent(kept[len(kept)-2].Prefix, kept[len(kept)-1].Prefix)
		if !ok {
			break
		}

		merged := kept[len(kept)-2]
		merged.Prefix = parent
		absorbEntry(&merged, kept[len(kept)-1])
		kept[len(kept)-2] = merged
		kept = kept[:len(kept)-1]
	}
	return kept
}

func siblingParent(a, b netip.Prefix) (netip.Prefix, bool) {
	if a.Bits() != b.Bits() || a.Addr().Is4() != b.Addr().Is4() {
		return netip.Prefix{}, false
	}

	parentBits := a.Bits() - 1
	if !withinBounds(netip.PrefixFrom(a.Addr(), parentBits)) {
		return netip.Prefix{}, false
	}

	parent := netip.PrefixFrom(a.Addr(), parentBits).Masked()
	if parent != netip.PrefixFrom(b.Addr(), parentBits).Masked() || !isPublicPrefix(parent) {
		return netip.Prefix{}, false
	}
	return parent, true
}
