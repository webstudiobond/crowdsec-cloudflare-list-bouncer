package bouncer_test

import (
	"context"
	"io"
	"net/http"
	"strings"
	"sync"

	"github.com/webstudiobond/crowdsec-cloudflare-list-bouncer/internal/cloudflare"
	"github.com/webstudiobond/crowdsec-cloudflare-list-bouncer/internal/crowdsec"
)

type roundTripFunc func(req *http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(req *http.Request) (*http.Response, error) {
	return f(req)
}

func httpJSONResponse(status int, body, retryAfter string) *http.Response {
	header := make(http.Header)
	if retryAfter != "" {
		header.Set("Retry-After", retryAfter)
	}
	return &http.Response{
		StatusCode: status,
		Body:       io.NopCloser(strings.NewReader(body)),
		Header:     header,
	}
}

type mockCSStreamer struct {
	err           error
	startupCalls  []bool
	resp          crowdsec.StreamResponse
	totalCalls    int
	failAfterCall int
}

func (m *mockCSStreamer) StreamDecisions(_ context.Context, startup bool) (crowdsec.StreamResponse, error) {
	m.totalCalls++
	m.startupCalls = append(m.startupCalls, startup)
	if m.err != nil && (m.failAfterCall == 0 || m.totalCalls <= m.failAfterCall) {
		return crowdsec.StreamResponse{}, m.err
	}
	return m.resp, nil
}

type mockCSFullClient struct {
	streamErr        error
	overlayErr       error
	overlayOrigins   []string
	overlayDecisions []crowdsec.Decision
	startupCalls     []bool
	deletedCallbacks []bool
	streamResp       crowdsec.StreamResponse
	overlayCalls     int
	streamCalls      int
}

func (m *mockCSFullClient) StreamDecisions(_ context.Context, _ bool) (crowdsec.StreamResponse, error) {
	return m.streamResp, m.streamErr
}

func (m *mockCSFullClient) StreamDecisionsFunc(
	_ context.Context,
	startup bool,
	onNew, onDeleted func(crowdsec.Decision) error,
) (crowdsec.StreamStats, error) {
	m.streamCalls++
	m.startupCalls = append(m.startupCalls, startup)
	m.deletedCallbacks = append(m.deletedCallbacks, onDeleted != nil)
	if m.streamErr != nil {
		return crowdsec.StreamStats{}, m.streamErr
	}

	var stats crowdsec.StreamStats
	for _, d := range m.streamResp.New {
		if onNew != nil {
			if err := onNew(d); err != nil {
				return stats, err
			}
		}
		stats.NewCount++
	}
	for _, d := range m.streamResp.Deleted {
		if onDeleted != nil {
			if err := onDeleted(d); err != nil {
				return stats, err
			}
		}
		stats.DeletedCount++
	}
	return stats, nil
}

func (m *mockCSFullClient) ListDecisionsFunc(
	_ context.Context,
	origins []string,
	onDecision func(crowdsec.Decision) error,
) (int, error) {
	m.overlayCalls++
	m.overlayOrigins = append([]string(nil), origins...)
	if m.overlayErr != nil {
		return 0, m.overlayErr
	}
	count := 0
	for _, d := range m.overlayDecisions {
		if onDecision != nil {
			if err := onDecision(d); err != nil {
				return count, err
			}
		}
		count++
	}
	return count, nil
}

type mockCFManager struct {
	addErr       error
	findErr      error
	deleteErr    error
	listErr      error
	findResults  map[string]cloudflare.ListItem
	calls        []string
	addedItems   []cloudflare.ItemPayload
	deletedItems []string
	listItems    []cloudflare.ListItem
	mu           sync.Mutex
	listCalls    int
	findCalls    int
	addCalls     int
	deleteCalls  int
}

func (m *mockCFManager) AddItems(_ context.Context, _, _ string, items []cloudflare.ItemPayload) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.addCalls++
	m.calls = append(m.calls, "add")
	if m.addErr != nil {
		return m.addErr
	}
	m.addedItems = append(m.addedItems, items...)
	return nil
}

func (m *mockCFManager) FindItemByIP(_ context.Context, _, _, ip string) (cloudflare.ListItem, bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.findCalls++
	m.calls = append(m.calls, "find")
	if m.findErr != nil {
		return cloudflare.ListItem{}, false, m.findErr
	}
	if item, ok := m.findResults[ip]; ok {
		return item, true, nil
	}
	return cloudflare.ListItem{}, false, nil
}

func (m *mockCFManager) DeleteItems(_ context.Context, _, _ string, itemIDs []string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.deleteCalls++
	m.calls = append(m.calls, "delete")
	if m.deleteErr != nil {
		return m.deleteErr
	}
	m.deletedItems = append(m.deletedItems, itemIDs...)
	return nil
}

func (m *mockCFManager) ListItems(_ context.Context, _, _ string) ([]cloudflare.ListItem, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.listCalls++
	m.calls = append(m.calls, "list")
	if m.listErr != nil {
		return nil, m.listErr
	}
	return append([]cloudflare.ListItem(nil), m.listItems...), nil
}
