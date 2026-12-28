package bouncer

import (
	"fmt"
	"testing"

	"github.com/webstudiobond/crowdsec-cloudflare-list-bouncer/internal/crowdsec"
)

func TestStringPool(t *testing.T) {
	t.Parallel()

	pool := newStringPool()
	idA := pool.intern("origin_a")
	idB := pool.intern("origin_b")
	idAAgain := pool.intern("origin_a")

	if idA != idAAgain || idA == idB {
		t.Fatalf("unexpected intern ids: a=%d b=%d a2=%d", idA, idB, idAAgain)
	}
	if got, ok := pool.lookup("origin_b"); !ok || got != idB {
		t.Fatalf("lookup(origin_b) = (%d, %v), want (%d, true)", got, ok, idB)
	}
	if _, ok := pool.lookup("missing"); ok {
		t.Fatal("lookup(missing) should return false")
	}
	if got := pool.get(idA); got != "origin_a" {
		t.Fatalf("get(idA) = %q, want origin_a", got)
	}
	if got := pool.get(-1); got != "" {
		t.Fatalf("get(-1) = %q, want empty", got)
	}
	if got := pool.get(99); got != "" {
		t.Fatalf("get(99) = %q, want empty", got)
	}

	pool.reset()
	if len(pool.values) != 0 || len(pool.index) != 0 {
		t.Fatal("reset should empty pool")
	}
}

func TestDecisionState_StreamByIDAndBogon(t *testing.T) {
	t.Parallel()

	state := newDecisionState()
	items := []struct {
		decision crowdsec.Decision
		wantAdd  bool
	}{
		{decision: crowdsec.Decision{Origin: "src_1", Type: "act_1", Scope: "Ip", Value: "10.0.0.1", ID: 1}, wantAdd: false},
		{decision: crowdsec.Decision{Origin: "src_2", Type: "act_2", Scope: "Ip", Value: "192.0.2.10", Scenario: "s1", ID: 10}, wantAdd: true},
		{decision: crowdsec.Decision{Origin: "src_3", Type: "act_3", Scope: "Ip", Value: "192.0.2.10", Scenario: "s2", ID: 11}, wantAdd: true},
	}

	for _, tc := range items {
		if got := state.addStream(&tc.decision); got != tc.wantAdd {
			t.Fatalf("addStream(%+v) = %v, want %v", tc.decision, got, tc.wantAdd)
		}
	}
	if state.deleteStream(&crowdsec.Decision{ID: 999}) {
		t.Fatal("deleting absent ID must return false")
	}
	if !state.deleteStream(&crowdsec.Decision{ID: 10}) {
		t.Fatal("deleting existing ID must return true")
	}
	if state.count() != 1 {
		t.Fatalf("count = %d, want 1 sibling decision remaining", state.count())
	}
}

func TestDecisionState_SlotDedupAndIPv6Hosts(t *testing.T) {
	t.Parallel()

	state := newDecisionState()
	initial := crowdsec.Decision{Origin: "reban_src", Type: "reban_act", Scope: "Ip", Value: "192.0.2.40", Scenario: "old", ID: 100}
	renewed := crowdsec.Decision{Origin: initial.Origin, Type: initial.Type, Scope: initial.Scope, Value: initial.Value, Scenario: "new", ID: 200}
	if !state.addStream(&initial) || !state.addStream(&renewed) {
		t.Fatal("re-ban decisions must be stored")
	}
	if state.count() != 1 {
		t.Fatalf("count = %d, want 1 after slot replacement", state.count())
	}
	if _, stale := state.streamIDs[initial.ID]; stale {
		t.Fatal("replaced decision ID must be removed from streamIDs")
	}
	if !state.deleteStream(&crowdsec.Decision{ID: renewed.ID}) || state.count() != 0 {
		t.Fatalf("deleting renewed ID must clear slot without zombie ban, count=%d", state.count())
	}

	withID := crowdsec.Decision{Origin: "slot_src", Type: "slot_act", Scope: "Ip", Value: "192.0.2.41", ID: 300}
	state.addStream(&withID)
	siblingDel := crowdsec.Decision{Origin: withID.Origin, Type: withID.Type, Scope: withID.Scope, Value: withID.Value, ID: 301}
	if !state.deleteStream(&siblingDel) || state.count() != 0 || len(state.streamIDs) != 0 {
		t.Fatalf("slot deletion with sibling ID must clear both maps, count=%d ids=%d", state.count(), len(state.streamIDs))
	}

	v6HostA := crowdsec.Decision{Origin: "v6_src", Type: "v6_act", Scope: "Ip", Value: "2001:db8:cafe::1", ID: 401}
	v6HostB := crowdsec.Decision{Origin: v6HostA.Origin, Type: v6HostA.Type, Scope: "Ip", Value: "2001:db8:cafe::2", ID: 402}
	state.addStream(&v6HostA)
	state.addStream(&v6HostB)
	if state.count() != 2 {
		t.Fatalf("distinct IPv6 hosts in same /64 must keep independent slots, count=%d", state.count())
	}
	if !state.deleteStream(&crowdsec.Decision{ID: v6HostA.ID}) || state.count() != 1 {
		t.Fatalf("deleting one IPv6 host must preserve sibling host, count=%d", state.count())
	}
}

func TestDecisionState_IDLessAndNoInternOnDelete(t *testing.T) {
	t.Parallel()

	state := newDecisionState()
	idLess := crowdsec.Decision{Origin: "key_src", Type: "key_act", Scope: "Ip", Value: "192.0.2.11", Scenario: "k1"}
	if !state.addStream(&idLess) {
		t.Fatal("ID-less decision must be stored")
	}

	poolBefore := len(state.pool.values)
	if state.deleteStream(&crowdsec.Decision{Origin: "never_seen", Type: "never_type", Scope: "Ip", Value: "192.0.2.12"}) {
		t.Fatal("deleting unseen ID-less decision must return false")
	}
	if len(state.pool.values) != poolBefore {
		t.Fatal("deleteStream must not intern unseen strings")
	}
	if !state.deleteStream(&idLess) {
		t.Fatal("deleting existing ID-less decision must return true")
	}
}

func TestDecisionState_OverlayAndCompact(t *testing.T) {
	t.Parallel()

	state := newDecisionState()
	overlayID := make(map[int64]overlayKey)
	overlayK := make(map[overlayKey]activeDecision)
	ovA := crowdsec.Decision{Origin: "ov_src_1", Type: "ov_act", Scope: "Ip", Value: "198.51.100.1", ID: 50}
	ovAReplace := crowdsec.Decision{Origin: ovA.Origin, Type: ovA.Type, Scope: ovA.Scope, Value: ovA.Value, ID: 51}
	ovB := crowdsec.Decision{Origin: "ov_src_2", Type: ovA.Type, Scope: ovA.Scope, Value: ovA.Value}
	ovBad := crowdsec.Decision{Origin: "ov_src_bad", Type: ovA.Type, Scope: "Ip", Value: "10.0.0.9", ID: 52}
	if state.addToOverlay(&ovBad, overlayID, overlayK) {
		t.Fatal("bogon overlay decision must be rejected")
	}
	state.addToOverlay(&ovA, overlayID, overlayK)
	state.addToOverlay(&ovAReplace, overlayID, overlayK)
	state.addToOverlay(&ovB, overlayID, overlayK)
	if _, stale := overlayID[ovA.ID]; stale {
		t.Fatal("replaced overlay ID must be removed")
	}
	state.commitOverlay(overlayID, overlayK)
	if state.count() != 2 {
		t.Fatalf("count = %d, want 2 overlay origins for same IP", state.count())
	}

	streamEntry := crowdsec.Decision{Origin: "compact_src", Type: "compact_act", Scope: "Ip", Value: "198.51.100.9", ID: 60}
	state.addStream(&streamEntry)

	for i := range stringPoolInitialCompactAt + 10 {
		state.pool.intern(fmt.Sprintf("ephemeral-scenario-%d", i))
	}
	state.compactIfNeeded()
	if len(state.pool.values) >= 16 || state.compactAt != stringPoolInitialCompactAt {
		t.Fatalf("len=%d compactAt=%d, want <16 and %d", len(state.pool.values), state.compactAt, stringPoolInitialCompactAt)
	}
	if !state.deleteStream(&crowdsec.Decision{ID: streamEntry.ID}) {
		t.Fatal("stream ID lookup must still work after compaction")
	}
	if !state.deleteStream(&crowdsec.Decision{ID: ovAReplace.ID}) {
		t.Fatal("overlay ID lookup must still work after compaction")
	}
	if !state.deleteStream(&ovB) || state.count() != 0 {
		t.Fatalf("overlay slot deletion must remove remaining entry, count=%d", state.count())
	}

	state.reset()
	if state.count() != 0 || len(state.pool.values) != 0 {
		t.Fatal("reset must clear decisions and pool")
	}
}

func TestDecisionState_DeleteOverlayBySlot(t *testing.T) {
	t.Parallel()

	state := newDecisionState()
	ovID := make(map[int64]overlayKey)
	ovK := make(map[overlayKey]activeDecision)
	ovEntry := crowdsec.Decision{Origin: "ov_slot_src", Type: "ov_slot_act", Scope: "Ip", Value: "198.51.100.3", ID: 55}
	state.addToOverlay(&ovEntry, ovID, ovK)
	state.commitOverlay(ovID, ovK)

	if !state.deleteStream(&crowdsec.Decision{Origin: ovEntry.Origin, Type: ovEntry.Type, Scope: ovEntry.Scope, Value: ovEntry.Value}) {
		t.Fatal("overlay entry with ID must be deleted by slot")
	}
	if state.count() != 0 || len(state.overlayByID) != 0 {
		t.Fatalf("expected overlay maps cleared, count=%d ids=%d", state.count(), len(state.overlayByID))
	}
}

func TestDecisionState_DeleteMissesAndForEach(t *testing.T) {
	t.Parallel()

	state := newDecisionState()
	idLess := crowdsec.Decision{Origin: "known_src", Type: "known_act", Scope: "Ip", Value: "192.0.2.61"}
	withID := crowdsec.Decision{Origin: idLess.Origin, Type: idLess.Type, Scope: "Ip", Value: "192.0.2.62", ID: 7}
	state.addStream(&idLess)
	state.addStream(&withID)

	misses := []crowdsec.Decision{
		{Origin: idLess.Origin, Type: idLess.Type, Scope: "Ip", Value: "10.0.0.5"},
		{Origin: idLess.Origin, Type: "unseen_act", Scope: "Ip", Value: "192.0.2.63"},
		{Origin: idLess.Origin, Type: idLess.Type, Scope: "Ip", Value: "192.0.2.64"},
	}
	for _, d := range misses {
		if state.deleteStream(&d) {
			t.Fatalf("expected deleteStream(%+v) = false", d)
		}
	}

	ovID := make(map[int64]overlayKey)
	ovK := make(map[overlayKey]activeDecision)
	ovOne := crowdsec.Decision{Origin: "ov_a", Type: "ov_t", Scope: "Ip", Value: "198.51.100.61", ID: 8}
	ovTwo := crowdsec.Decision{Origin: ovOne.Origin, Type: ovOne.Type, Scope: "Ip", Value: "198.51.100.62"}
	state.addToOverlay(&ovOne, ovID, ovK)
	state.addToOverlay(&ovTwo, ovID, ovK)
	state.commitOverlay(ovID, ovK)

	streamKeep := crowdsec.Decision{Origin: ovOne.Origin, Type: ovOne.Type, Scope: "Ip", Value: "198.51.100.65", ID: 9}
	state.addStream(&streamKeep)
	if !state.deleteStream(&crowdsec.Decision{Origin: "unseen_origin", Type: ovOne.Type, Scope: "Ip", Value: "198.51.100.65"}) {
		t.Fatal("stream slot must be deleted even when origin is unseen")
	}

	visited := 0
	state.forEach(func(_ activeDecision) {
		visited++
	})
	if visited != 4 {
		t.Fatalf("visited = %d, want 4 across all maps", visited)
	}
}
