package bouncer

import (
	"cmp"
	"net/netip"
	"slices"

	"github.com/webstudiobond/crowdsec-cloudflare-list-bouncer/internal/config"
	"github.com/webstudiobond/crowdsec-cloudflare-list-bouncer/internal/httputil"
	"github.com/webstudiobond/crowdsec-cloudflare-list-bouncer/internal/netutil"
)

const maxCFCommentBytes = 500

type entryMeta struct {
	originID   int
	scenarioID int
}

type desiredItem struct {
	prefix   netip.Prefix
	comment  string
	origin   string
	scenario string
}

type desiredPlan struct {
	items  map[netip.Prefix]desiredItem
	capped int
}

func buildDesiredState(cfg *config.TargetConfig, state *decisionState) desiredPlan {
	metas := make([]entryMeta, 0)
	entries := make([]netutil.PrefixEntry, 0)

	state.forEach(func(dec activeDecision) {
		origin := state.pool.get(dec.originID)
		dType := state.pool.get(dec.typeID)
		priority, ok := cfg.OriginPriority(origin)
		if !ok || !cfg.AllowsDecision(origin, dType) {
			return
		}

		idx := len(metas)
		metas = append(metas, entryMeta{
			originID:   dec.originID,
			scenarioID: dec.scenarioID,
		})
		entries = append(entries, netutil.PrefixEntry{
			Prefix:   dec.prefix,
			Priority: priority,
			Metadata: idx,
		})
	})

	if len(entries) == 0 {
		return desiredPlan{items: make(map[netip.Prefix]desiredItem)}
	}

	merged := netutil.MergePrefixes(entries, cfg.MergeSubnets)
	capped := 0
	if cfg.MaxListItems > 0 && len(merged) > cfg.MaxListItems {
		slices.SortFunc(merged, compareMergedByPriority)
		capped = len(merged) - cfg.MaxListItems
		merged = merged[:cfg.MaxListItems]
	}

	items := make(map[netip.Prefix]desiredItem, len(merged))
	for _, entry := range merged {
		meta := metas[entry.Metadata]
		origin := state.pool.get(meta.originID)
		scenario := state.pool.get(meta.scenarioID)
		items[entry.Prefix] = desiredItem{
			prefix:   entry.Prefix,
			comment:  formatComment(cfg.CFCommentPrefix, scenario),
			origin:   origin,
			scenario: scenario,
		}
	}

	return desiredPlan{
		items:  items,
		capped: capped,
	}
}

func formatComment(prefix, scenario string) string {
	return httputil.TruncateText(prefix+":"+scenario, maxCFCommentBytes)
}

func computeIncrementalDiff(desired map[netip.Prefix]desiredItem, uuidCache map[netip.Prefix]string) (toAdd []desiredItem, toDelete []netip.Prefix) {
	for prefix, item := range desired {
		if _, exists := uuidCache[prefix]; !exists {
			toAdd = append(toAdd, item)
		}
	}
	for prefix := range uuidCache {
		if _, exists := desired[prefix]; !exists {
			toDelete = append(toDelete, prefix)
		}
	}

	slices.SortFunc(toAdd, func(a, b desiredItem) int {
		return comparePrefixes(a.prefix, b.prefix)
	})
	slices.SortFunc(toDelete, comparePrefixes)
	return toAdd, toDelete
}

func compareMergedByPriority(a, b netutil.PrefixEntry) int {
	return cmp.Or(
		cmp.Compare(a.Priority, b.Priority),
		comparePrefixes(a.Prefix, b.Prefix),
	)
}

func comparePrefixes(a, b netip.Prefix) int {
	return cmp.Or(
		a.Addr().Compare(b.Addr()),
		cmp.Compare(a.Bits(), b.Bits()),
	)
}
