package bouncer

import (
	"net/netip"
	"slices"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/webstudiobond/crowdsec-cloudflare-list-bouncer/internal/config"
	"github.com/webstudiobond/crowdsec-cloudflare-list-bouncer/internal/crowdsec"
)

func TestBuildDesiredState(t *testing.T) {
	t.Parallel()

	origins := []string{"high_src", "low_src"}
	decisionTypes := []string{"act_x"}

	state := newDecisionState()
	seed := []crowdsec.Decision{
		{Origin: origins[1], Type: decisionTypes[0], Scope: "Ip", Value: "192.0.2.0", Scenario: "s0", ID: 1},
		{Origin: origins[1], Type: decisionTypes[0], Scope: "Ip", Value: "192.0.2.1", Scenario: "s1", ID: 2},
		{Origin: origins[1], Type: decisionTypes[0], Scope: "Range", Value: "198.51.100.0/24", Scenario: "wide", ID: 3},
		{Origin: origins[0], Type: decisionTypes[0], Scope: "Ip", Value: "198.51.100.5", Scenario: "narrow-high", ID: 4},
		{Origin: origins[0], Type: decisionTypes[0], Scope: "Ip", Value: "203.0.113.9", Scenario: "top", ID: 5},
	}
	for i := range seed {
		state.addStream(&seed[i])
	}

	t.Run("subsumption always on without sibling merge", func(t *testing.T) {
		cfg := config.TargetConfig{
			CFCommentPrefix:      "cs",
			AllowedOrigins:       origins,
			AllowedDecisionTypes: decisionTypes,
			MergeSubnets:         false,
		}
		plan := buildDesiredState(&cfg, state)
		if len(plan.items) != 4 || plan.capped != 0 {
			t.Fatalf("items=%d capped=%d, want 4 and 0", len(plan.items), plan.capped)
		}
		if _, ok := plan.items[netip.MustParsePrefix("198.51.100.0/24")]; !ok {
			t.Fatal("expected covering /24 prefix to survive subsumption")
		}
	})

	t.Run("sibling merging and deterministic max_list_items cap", func(t *testing.T) {
		cfg := config.TargetConfig{
			CFCommentPrefix:      "cs",
			AllowedOrigins:       origins,
			AllowedDecisionTypes: decisionTypes,
			MergeSubnets:         true,
			MaxListItems:         2,
		}
		plan := buildDesiredState(&cfg, state)
		if len(plan.items) != 2 || plan.capped != 1 {
			t.Fatalf("items=%d capped=%d, want 2 and 1", len(plan.items), plan.capped)
		}
		if _, ok := plan.items[netip.MustParsePrefix("198.51.100.0/24")]; !ok {
			t.Error("subsumed /24 inherited high priority and must survive cap")
		}
		if _, ok := plan.items[netip.MustParsePrefix("203.0.113.9/32")]; !ok {
			t.Error("high priority /32 must survive cap")
		}
	})

	t.Run("formatComment truncates utf8 safely at 500 bytes", func(t *testing.T) {
		comment := formatComment("cs", strings.Repeat("€", 300))
		if len(comment) > maxCFCommentBytes || !utf8.ValidString(comment) {
			t.Fatalf("comment len=%d valid=%v, want <= %d valid UTF-8", len(comment), utf8.ValidString(comment), maxCFCommentBytes)
		}
	})
}

func TestComputeIncrementalDiff(t *testing.T) {
	t.Parallel()

	pAdd := netip.MustParsePrefix("192.0.2.2/32")
	pKeep := netip.MustParsePrefix("192.0.2.1/32")
	pDel := netip.MustParsePrefix("198.51.100.1/32")

	desired := map[netip.Prefix]desiredItem{
		pAdd:  {prefix: pAdd, comment: "cs:add"},
		pKeep: {prefix: pKeep, comment: "cs:keep"},
	}
	cache := map[netip.Prefix]string{
		pKeep: "uuid-keep",
		pDel:  "uuid-del",
	}

	toAdd, toDelete := computeIncrementalDiff(desired, cache)
	if len(toAdd) != 1 || toAdd[0].prefix != pAdd {
		t.Fatalf("toAdd = %+v, want [%s]", toAdd, pAdd)
	}
	if !slices.Equal(toDelete, []netip.Prefix{pDel}) {
		t.Fatalf("toDelete = %v, want [%s]", toDelete, pDel)
	}
}
