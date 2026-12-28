package bouncer

import (
	"net/netip"
	"strings"

	"github.com/webstudiobond/crowdsec-cloudflare-list-bouncer/internal/crowdsec"
	"github.com/webstudiobond/crowdsec-cloudflare-list-bouncer/internal/netutil"
)

const stringPoolInitialCompactAt = 4096

type stringPool struct {
	index  map[string]int
	values []string
}

func newStringPool() stringPool {
	return stringPool{
		index: make(map[string]int),
	}
}

func (p *stringPool) intern(s string) int {
	if id, ok := p.index[s]; ok {
		return id
	}
	id := len(p.values)
	p.values = append(p.values, s)
	p.index[s] = id
	return id
}

func (p *stringPool) lookup(s string) (int, bool) {
	id, ok := p.index[s]
	return id, ok
}

func (p *stringPool) get(id int) string {
	if id < 0 || id >= len(p.values) {
		return ""
	}
	return p.values[id]
}

func (p *stringPool) reset() {
	clear(p.index)
	p.values = p.values[:0]
}

type decisionSlot struct {
	rawPrefix netip.Prefix
	typeID    int
	isRange   bool
}

type overlayKey struct {
	rawPrefix netip.Prefix
	typeID    int
	originID  int
	isRange   bool
}

type activeDecision struct {
	prefix     netip.Prefix
	originID   int
	typeID     int
	scenarioID int
	id         int64
}

type decisionState struct {
	streamSlots map[decisionSlot]activeDecision
	streamIDs   map[int64]decisionSlot
	overlayByID map[int64]overlayKey
	overlayByK  map[overlayKey]activeDecision
	pool        stringPool
	compactAt   int
}

func newDecisionState() *decisionState {
	return &decisionState{
		streamSlots: make(map[decisionSlot]activeDecision),
		streamIDs:   make(map[int64]decisionSlot),
		overlayByID: make(map[int64]overlayKey),
		overlayByK:  make(map[overlayKey]activeDecision),
		pool:        newStringPool(),
		compactAt:   stringPoolInitialCompactAt,
	}
}

func (s *decisionState) reset() {
	clear(s.streamSlots)
	clear(s.streamIDs)
	clear(s.overlayByID)
	clear(s.overlayByK)
	s.pool.reset()
	s.compactAt = stringPoolInitialCompactAt
}

func normalizeDecisionPrefix(scope, value string) (prefix, rawPrefix netip.Prefix, isRange, ok bool) {
	prefix, ok = netutil.NormalizePrefix(scope, value)
	if !ok {
		return netip.Prefix{}, netip.Prefix{}, false, false
	}
	rawPrefix, _ = netutil.ParseCanonicalPrefix(strings.TrimSpace(value))
	return prefix, rawPrefix, strings.EqualFold(scope, "Range"), true
}

func (s *decisionState) addStream(d *crowdsec.Decision) bool {
	prefix, rawPrefix, isRange, ok := normalizeDecisionPrefix(d.Scope, d.Value)
	if !ok {
		return false
	}

	originID := s.pool.intern(d.Origin)
	typeID := s.pool.intern(d.Type)
	scenarioID := s.pool.intern(d.Scenario)
	slot := decisionSlot{
		rawPrefix: rawPrefix,
		typeID:    typeID,
		isRange:   isRange,
	}
	if prev, exists := s.streamSlots[slot]; exists && prev.id > 0 && prev.id != d.ID {
		delete(s.streamIDs, prev.id)
	}
	s.streamSlots[slot] = activeDecision{
		prefix:     prefix,
		originID:   originID,
		typeID:     typeID,
		scenarioID: scenarioID,
		id:         d.ID,
	}
	if d.ID > 0 {
		s.streamIDs[d.ID] = slot
	}
	return true
}

func (s *decisionState) addToOverlay(d *crowdsec.Decision, byID map[int64]overlayKey, byK map[overlayKey]activeDecision) bool {
	prefix, rawPrefix, isRange, ok := normalizeDecisionPrefix(d.Scope, d.Value)
	if !ok {
		return false
	}

	originID := s.pool.intern(d.Origin)
	typeID := s.pool.intern(d.Type)
	scenarioID := s.pool.intern(d.Scenario)
	key := overlayKey{
		rawPrefix: rawPrefix,
		typeID:    typeID,
		originID:  originID,
		isRange:   isRange,
	}
	if prev, exists := byK[key]; exists && prev.id > 0 && prev.id != d.ID {
		delete(byID, prev.id)
	}
	byK[key] = activeDecision{
		prefix:     prefix,
		originID:   originID,
		typeID:     typeID,
		scenarioID: scenarioID,
		id:         d.ID,
	}
	if d.ID > 0 {
		byID[d.ID] = key
	}
	return true
}

func (s *decisionState) deleteStream(d *crowdsec.Decision) bool {
	byID := s.deleteByID(d.ID)
	bySlot := s.deleteBySlot(d)
	return byID || bySlot
}

func (s *decisionState) deleteByID(id int64) bool {
	if id <= 0 {
		return false
	}

	deleted := false
	if slot, ok := s.streamIDs[id]; ok {
		delete(s.streamIDs, id)
		delete(s.streamSlots, slot)
		deleted = true
	}
	if key, ok := s.overlayByID[id]; ok {
		delete(s.overlayByID, id)
		delete(s.overlayByK, key)
		deleted = true
	}
	return deleted
}

func (s *decisionState) deleteBySlot(d *crowdsec.Decision) bool {
	_, rawPrefix, isRange, ok := normalizeDecisionPrefix(d.Scope, d.Value)
	if !ok {
		return false
	}
	typeID, ok := s.pool.lookup(d.Type)
	if !ok {
		return false
	}

	deleted := false
	slot := decisionSlot{
		rawPrefix: rawPrefix,
		typeID:    typeID,
		isRange:   isRange,
	}
	if entry, exists := s.streamSlots[slot]; exists {
		delete(s.streamSlots, slot)
		if entry.id > 0 {
			delete(s.streamIDs, entry.id)
		}
		deleted = true
	}

	originID, ok := s.pool.lookup(d.Origin)
	if !ok {
		return deleted
	}
	key := overlayKey{
		rawPrefix: rawPrefix,
		typeID:    typeID,
		originID:  originID,
		isRange:   isRange,
	}
	if entry, exists := s.overlayByK[key]; exists {
		delete(s.overlayByK, key)
		if entry.id > 0 {
			delete(s.overlayByID, entry.id)
		}
		deleted = true
	}
	return deleted
}

func (s *decisionState) commitOverlay(byID map[int64]overlayKey, byK map[overlayKey]activeDecision) {
	s.overlayByID = byID
	s.overlayByK = byK
}

func (s *decisionState) count() int {
	return len(s.streamSlots) + len(s.overlayByK)
}

func (s *decisionState) forEach(fn func(activeDecision)) {
	for _, entry := range s.streamSlots {
		fn(entry)
	}
	for _, entry := range s.overlayByK {
		fn(entry)
	}
}

func (s *decisionState) compactIfNeeded() {
	if len(s.pool.values) < s.compactAt {
		return
	}

	nextPool := newStringPool()
	remap := func(dec activeDecision) activeDecision {
		return activeDecision{
			prefix:     dec.prefix,
			originID:   nextPool.intern(s.pool.get(dec.originID)),
			typeID:     nextPool.intern(s.pool.get(dec.typeID)),
			scenarioID: nextPool.intern(s.pool.get(dec.scenarioID)),
			id:         dec.id,
		}
	}

	nextStreamSlots := make(map[decisionSlot]activeDecision, len(s.streamSlots))
	nextStreamIDs := make(map[int64]decisionSlot, len(s.streamIDs))
	for oldSlot, dec := range s.streamSlots {
		mapped := remap(dec)
		newSlot := decisionSlot{
			rawPrefix: oldSlot.rawPrefix,
			typeID:    mapped.typeID,
			isRange:   oldSlot.isRange,
		}
		nextStreamSlots[newSlot] = mapped
		if mapped.id > 0 {
			nextStreamIDs[mapped.id] = newSlot
		}
	}

	nextOverlayByK := make(map[overlayKey]activeDecision, len(s.overlayByK))
	nextOverlayByID := make(map[int64]overlayKey, len(s.overlayByID))
	for oldKey, dec := range s.overlayByK {
		mapped := remap(dec)
		newKey := overlayKey{
			rawPrefix: oldKey.rawPrefix,
			typeID:    mapped.typeID,
			originID:  mapped.originID,
			isRange:   oldKey.isRange,
		}
		nextOverlayByK[newKey] = mapped
		if mapped.id > 0 {
			nextOverlayByID[mapped.id] = newKey
		}
	}

	s.streamSlots = nextStreamSlots
	s.streamIDs = nextStreamIDs
	s.overlayByK = nextOverlayByK
	s.overlayByID = nextOverlayByID
	s.pool = nextPool
	s.compactAt = max(stringPoolInitialCompactAt, len(s.pool.values)*2)
}
