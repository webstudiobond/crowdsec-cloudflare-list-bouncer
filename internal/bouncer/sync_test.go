package bouncer_test

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/webstudiobond/crowdsec-cloudflare-list-bouncer/internal/bouncer"
	"github.com/webstudiobond/crowdsec-cloudflare-list-bouncer/internal/cloudflare"
	"github.com/webstudiobond/crowdsec-cloudflare-list-bouncer/internal/config"
	"github.com/webstudiobond/crowdsec-cloudflare-list-bouncer/internal/crowdsec"
)

func TestReconcileFromCloudflare(t *testing.T) {
	t.Parallel()

	target := config.TargetConfig{
		Name:                 "target-reconcile",
		CFApiToken:           "tok-reconcile",
		CFAccountID:          "acc-reconcile",
		CFListID:             "list-reconcile",
		CFCommentPrefix:      "cs",
		AllowedOrigins:       []string{"rec_src"},
		AllowedDecisionTypes: []string{"rec_act"},
	}
	mainCfg := config.MainConfig{Targets: []config.TargetConfig{target}, PollInterval: time.Second}

	mockCS := &mockCSStreamer{
		resp: crowdsec.StreamResponse{
			New: []crowdsec.Decision{
				{Origin: target.AllowedOrigins[0], Type: target.AllowedDecisionTypes[0], Scope: "Ip", Value: "192.0.2.81", Scenario: "s1", ID: 1},
				{Origin: target.AllowedOrigins[0], Type: target.AllowedDecisionTypes[0], Scope: "Range", Value: "2001:db8:abcd::/64", Scenario: "s2", ID: 2},
			},
		},
	}
	mockCF := &mockCFManager{
		listItems: []cloudflare.ListItem{
			{ID: "uuid-keep", IP: "192.0.2.81"},
			{ID: "uuid-dup", IP: "192.0.2.81/32"},
			{ID: "uuid-narrow-v6", IP: "2001:db8:abcd::1"},
			{ID: "uuid-stale", IP: "198.51.100.9"},
			{ID: "uuid-garbage", IP: "not-an-ip"},
		},
	}
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	b := bouncer.New(&mainCfg, mockCS, func(string) bouncer.CloudflareListManager { return mockCF }, logger)

	if err := b.SyncTick(context.Background(), true); err != nil {
		t.Fatalf("SyncTick failed: %v", err)
	}
	if !slices.Equal(mockCF.calls, []string{"list", "delete", "add"}) {
		t.Fatalf("call order = %v, want [list delete add]", mockCF.calls)
	}
	wantDel := []string{"uuid-dup", "uuid-narrow-v6", "uuid-stale", "uuid-garbage"}
	if !slices.Equal(mockCF.deletedItems, wantDel) {
		t.Fatalf("deletedItems = %v, want %v", mockCF.deletedItems, wantDel)
	}
	if len(mockCF.addedItems) != 1 || mockCF.addedItems[0].IP != "2001:db8:abcd::/64" {
		t.Fatalf("addedItems = %+v, want [2001:db8:abcd::/64]", mockCF.addedItems)
	}

	mockCS.resp = crowdsec.StreamResponse{}
	if err := b.SyncTick(context.Background(), false); err != nil {
		t.Fatalf("idle tick failed: %v", err)
	}
	if len(mockCF.calls) != 3 {
		t.Fatalf("idle tick must skip Cloudflare calls, calls=%v", mockCF.calls)
	}

	mockCF.addErr = errors.New("write failed")
	mockCS.resp = crowdsec.StreamResponse{
		New: []crowdsec.Decision{
			{Origin: target.AllowedOrigins[0], Type: target.AllowedDecisionTypes[0], Scope: "Ip", Value: "192.0.2.99", Scenario: "s3", ID: 3},
		},
	}
	if err := b.SyncTick(context.Background(), false); err != nil {
		t.Fatalf("tick with add error failed unexpectedly: %v", err)
	}

	mockCF.addErr = nil
	mockCS.resp = crowdsec.StreamResponse{}
	listCallsBefore := mockCF.listCalls
	if err := b.SyncTick(context.Background(), false); err != nil {
		t.Fatalf("recovery tick failed: %v", err)
	}
	if mockCF.listCalls != listCallsBefore+1 {
		t.Fatal("expected cache invalidation to force ListItems on recovery tick")
	}
}

func TestIncrementalSync_StormProtection(t *testing.T) {
	t.Parallel()

	target := config.TargetConfig{
		Name:                 "target-storm",
		CFApiToken:           "tok-storm",
		CFAccountID:          "acc-storm",
		CFListID:             "list-storm",
		CFCommentPrefix:      "cs",
		AllowedOrigins:       []string{"storm_src"},
		AllowedDecisionTypes: []string{"storm_act"},
	}
	mainCfg := config.MainConfig{Targets: []config.TargetConfig{target}, PollInterval: time.Second}

	initialNew := make([]crowdsec.Decision, 0, 12)
	for i := range 12 {
		initialNew = append(initialNew, crowdsec.Decision{
			Origin:   target.AllowedOrigins[0],
			Type:     target.AllowedDecisionTypes[0],
			Scope:    "Ip",
			Value:    fmt.Sprintf("203.0.113.%d", i+1),
			Scenario: "burst",
			ID:       int64(i + 1),
		})
	}
	mockCS := &mockCSStreamer{resp: crowdsec.StreamResponse{New: initialNew}}
	mockCF := &mockCFManager{}
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	b := bouncer.New(&mainCfg, mockCS, func(string) bouncer.CloudflareListManager { return mockCF }, logger)

	if err := b.SyncTick(context.Background(), true); err != nil {
		t.Fatalf("startup failed: %v", err)
	}

	mockCF.listItems = make([]cloudflare.ListItem, 0, 12)
	for i := range 12 {
		mockCF.listItems = append(mockCF.listItems, cloudflare.ListItem{
			ID: fmt.Sprintf("uuid-storm-%d", i+1),
			IP: fmt.Sprintf("203.0.113.%d", i+1),
		})
	}

	delBatch := make([]crowdsec.Decision, 0, 12)
	for i := range 12 {
		delBatch = append(delBatch, crowdsec.Decision{ID: int64(i + 1)})
	}
	mockCS.resp = crowdsec.StreamResponse{Deleted: delBatch}
	mockCF.listErr = errors.New("storm list failed")
	if err := b.SyncTick(context.Background(), false); err != nil {
		t.Fatalf("storm delete error tick failed: %v", err)
	}
	if mockCF.findCalls != 0 || mockCF.listCalls != 2 {
		t.Fatalf("expected storm reconcile failure to use ListItems, find=%d list=%d", mockCF.findCalls, mockCF.listCalls)
	}

	mockCF.listErr = nil
	mockCS.resp = crowdsec.StreamResponse{}
	if err := b.SyncTick(context.Background(), false); err != nil {
		t.Fatalf("storm delete recovery tick failed: %v", err)
	}
	if mockCF.findCalls != 0 || mockCF.listCalls != 3 {
		t.Fatalf("expected storm protection to recover via ListItems instead of FindItemByIP, find=%d list=%d", mockCF.findCalls, mockCF.listCalls)
	}

	singleIP := "198.51.100.77"
	mockCS.resp = crowdsec.StreamResponse{
		New: []crowdsec.Decision{
			{Origin: target.AllowedOrigins[0], Type: target.AllowedDecisionTypes[0], Scope: "Ip", Value: singleIP, Scenario: "single", ID: 99},
		},
	}
	if err := b.SyncTick(context.Background(), false); err != nil {
		t.Fatalf("single add failed: %v", err)
	}
	mockCF.findResults = map[string]cloudflare.ListItem{
		singleIP: {ID: "uuid-single", IP: singleIP},
	}
	mockCS.resp = crowdsec.StreamResponse{Deleted: []crowdsec.Decision{{ID: 99}}}
	if err := b.SyncTick(context.Background(), false); err != nil {
		t.Fatalf("single delete failed: %v", err)
	}
	if mockCF.findCalls != 1 || mockCF.deleteCalls != 2 {
		t.Fatalf("expected FindItemByIP for small deletion, find=%d delete=%d", mockCF.findCalls, mockCF.deleteCalls)
	}
}

func TestCooldown_PerTargetAndPerAccount(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var rateLimitActive atomic.Bool
		rateLimitActive.Store(true)
		var httpCalls atomic.Int32

		transport := roundTripFunc(func(req *http.Request) (*http.Response, error) {
			httpCalls.Add(1)
			if rateLimitActive.Load() {
				return httpJSONResponse(http.StatusTooManyRequests, `{"success":false,"errors":[{"code":10040,"message":"quota"}],"messages":[],"result":null}`, "45"), nil
			}
			if req.Method == http.MethodPost {
				return httpJSONResponse(http.StatusOK, `{"success":true,"errors":[],"messages":[],"result":{"operation_id":""}}`, ""), nil
			}
			return httpJSONResponse(http.StatusOK, `{"success":true,"errors":[],"messages":[],"result":[]}`, ""), nil
		})
		realCF := cloudflare.NewClient("tok-real", &http.Client{Transport: transport})
		realCF.SetBaseURL("https://api.example.com/client/v4/")

		sharedOrigins := []string{"cd_src"}
		sharedTypes := []string{"cd_act"}
		targetA := config.TargetConfig{
			Name:                 "target-a",
			CFApiToken:           "tok-a",
			CFAccountID:          "shared-account",
			CFListID:             "list-a",
			CFCommentPrefix:      "cs",
			AllowedOrigins:       sharedOrigins,
			AllowedDecisionTypes: sharedTypes,
		}
		targetB := config.TargetConfig{
			Name:                 "target-b",
			CFApiToken:           "tok-b",
			CFAccountID:          targetA.CFAccountID,
			CFListID:             "list-b",
			CFCommentPrefix:      "cs",
			AllowedOrigins:       sharedOrigins,
			AllowedDecisionTypes: sharedTypes,
		}
		mainCfg := config.MainConfig{Targets: []config.TargetConfig{targetA, targetB}, PollInterval: 10 * time.Second}
		mockCS := &mockCSStreamer{
			resp: crowdsec.StreamResponse{
				New: []crowdsec.Decision{
					{Origin: sharedOrigins[0], Type: sharedTypes[0], Scope: "Ip", Value: "192.0.2.5", Scenario: "rate", ID: 1},
				},
			},
		}
		logger := slog.New(slog.NewTextHandler(io.Discard, nil))
		b := bouncer.New(&mainCfg, mockCS, func(string) bouncer.CloudflareListManager { return realCF }, logger)

		if err := b.SyncTick(context.Background(), true); err != nil {
			t.Fatalf("initial tick failed: %v", err)
		}
		if httpCalls.Load() != 1 {
			t.Fatalf("shared account cooldown must skip sibling targetB immediately, httpCalls=%d", httpCalls.Load())
		}

		mockCS.resp = crowdsec.StreamResponse{
			New: []crowdsec.Decision{
				{Origin: sharedOrigins[0], Type: sharedTypes[0], Scope: "Ip", Value: "192.0.2.6", Scenario: "rate2", ID: 2},
			},
		}
		time.Sleep(10 * time.Second)
		if err := b.SyncTick(context.Background(), false); err != nil {
			t.Fatalf("cooldown tick failed: %v", err)
		}
		if httpCalls.Load() != 1 {
			t.Fatalf("expected Cloudflare calls to stay paused during cooldown, httpCalls=%d", httpCalls.Load())
		}

		rateLimitActive.Store(false)
		time.Sleep(40 * time.Second)
		if err := b.SyncTick(context.Background(), false); err != nil {
			t.Fatalf("recovery tick failed: %v", err)
		}
		if httpCalls.Load() <= 1 {
			t.Fatalf("expected both targets to sync after Retry-After=45s elapsed, httpCalls=%d", httpCalls.Load())
		}
	})
}

func TestVerboseVsSummaryLogging(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name  string
		level slog.Level
	}{
		{name: "summary at info level", level: slog.LevelInfo},
		{name: "verbose at debug level", level: slog.LevelDebug},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			target := config.TargetConfig{
				Name:                 "target-log",
				CFApiToken:           "tok-log",
				CFAccountID:          "acc-log",
				CFListID:             "list-log",
				CFCommentPrefix:      "cs",
				AllowedOrigins:       []string{"log_src"},
				AllowedDecisionTypes: []string{"log_act"},
			}
			mainCfg := config.MainConfig{Targets: []config.TargetConfig{target}, PollInterval: time.Second}
			mockCS := &mockCSStreamer{}
			mockCF := &mockCFManager{}
			logger := slog.New(slog.NewTextHandler(io.Discard, &slog.HandlerOptions{Level: tc.level}))
			b := bouncer.New(&mainCfg, mockCS, func(string) bouncer.CloudflareListManager { return mockCF }, logger)

			batch := make([]crowdsec.Decision, 0, 22)
			delBatch := make([]crowdsec.Decision, 0, 22)
			mockCF.listItems = make([]cloudflare.ListItem, 0, 22)
			for i := range 22 {
				ip := fmt.Sprintf("198.51.100.%d", i+1)
				batch = append(batch, crowdsec.Decision{
					Origin:   target.AllowedOrigins[0],
					Type:     target.AllowedDecisionTypes[0],
					Scope:    "Ip",
					Value:    ip,
					Scenario: "flood",
					ID:       int64(i + 1),
				})
				delBatch = append(delBatch, crowdsec.Decision{ID: int64(i + 1)})
				mockCF.listItems = append(mockCF.listItems, cloudflare.ListItem{
					ID: fmt.Sprintf("uuid-log-%d", i+1),
					IP: ip,
				})
			}

			mockCS.resp = crowdsec.StreamResponse{New: batch}
			if err := b.SyncTick(context.Background(), true); err != nil {
				t.Fatalf("reconcile with known UUIDs failed: %v", err)
			}

			mockCS.resp = crowdsec.StreamResponse{Deleted: delBatch}
			if err := b.SyncTick(context.Background(), false); err != nil {
				t.Fatalf("large delete tick failed: %v", err)
			}
			if len(mockCF.deletedItems) != 22 {
				t.Fatalf("deletedItems = %d, want 22", len(mockCF.deletedItems))
			}

			mockCS.resp = crowdsec.StreamResponse{New: batch}
			if err := b.SyncTick(context.Background(), false); err != nil {
				t.Fatalf("large add tick failed: %v", err)
			}
			if len(mockCF.addedItems) != 22 {
				t.Fatalf("addedItems = %d, want 22", len(mockCF.addedItems))
			}
		})
	}
}

func TestReconcileFromCloudflare_Errors(t *testing.T) {
	t.Parallel()

	cases := []struct {
		listErr   error
		deleteErr error
		addErr    error
		name      string
	}{
		{name: "list error", listErr: errors.New("list failed")},
		{name: "delete error non-rate-limit response error", deleteErr: &cloudflare.ResponseError{StatusCode: http.StatusBadRequest, Message: "bad request"}},
		{name: "add error during reconcile", addErr: errors.New("add failed")},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			target := config.TargetConfig{
				Name:                 "target-rec-err",
				CFApiToken:           "sample-reconcile-val",
				CFAccountID:          "acc-rec-err",
				CFListID:             "list-rec-err",
				CFCommentPrefix:      "cs",
				AllowedOrigins:       []string{"err_src"},
				AllowedDecisionTypes: []string{"err_act"},
			}
			mainCfg := config.MainConfig{Targets: []config.TargetConfig{target}, PollInterval: time.Second}
			mockCS := &mockCSStreamer{
				resp: crowdsec.StreamResponse{
					New: []crowdsec.Decision{
						{Origin: target.AllowedOrigins[0], Type: target.AllowedDecisionTypes[0], Scope: "Ip", Value: "203.0.113.55", ID: 1},
					},
				},
			}
			mockCF := &mockCFManager{
				listItems: []cloudflare.ListItem{{ID: "uuid-old", IP: "203.0.113.56"}},
				listErr:   tc.listErr,
				deleteErr: tc.deleteErr,
				addErr:    tc.addErr,
			}
			logger := slog.New(slog.NewTextHandler(io.Discard, nil))
			b := bouncer.New(&mainCfg, mockCS, func(string) bouncer.CloudflareListManager { return mockCF }, logger)

			if err := b.SyncTick(context.Background(), true); err != nil {
				t.Fatalf("SyncTick should log error and return nil, got %v", err)
			}
		})
	}
}

func TestIncrementalSync_UnknownAndDeleteErrors(t *testing.T) {
	t.Parallel()

	newSetup := func(mockCF *mockCFManager) (*bouncer.Bouncer, *mockCSStreamer, config.TargetConfig) {
		target := config.TargetConfig{
			Name:                 "target-inc-err",
			CFApiToken:           "sample-incremental-val",
			CFAccountID:          "acc-inc-err",
			CFListID:             "list-inc-err",
			CFCommentPrefix:      "cs",
			AllowedOrigins:       []string{"inc_src"},
			AllowedDecisionTypes: []string{"inc_act"},
		}
		mainCfg := config.MainConfig{Targets: []config.TargetConfig{target}, PollInterval: time.Second}
		mockCS := &mockCSStreamer{}
		logger := slog.New(slog.NewTextHandler(io.Discard, nil))
		b := bouncer.New(&mainCfg, mockCS, func(string) bouncer.CloudflareListManager { return mockCF }, logger)
		return b, mockCS, target
	}

	t.Run("delete error invalidates cache", func(t *testing.T) {
		t.Parallel()
		mockCF := &mockCFManager{
			listItems: []cloudflare.ListItem{{ID: "uuid-known", IP: "203.0.113.81"}},
		}
		b, mockCS, target := newSetup(mockCF)
		mockCS.resp = crowdsec.StreamResponse{
			New: []crowdsec.Decision{{Origin: target.AllowedOrigins[0], Type: target.AllowedDecisionTypes[0], Scope: "Ip", Value: "203.0.113.81", ID: 1}},
		}
		if err := b.SyncTick(context.Background(), true); err != nil {
			t.Fatalf("startup failed: %v", err)
		}

		mockCF.deleteErr = errors.New("delete failure")
		mockCS.resp = crowdsec.StreamResponse{Deleted: []crowdsec.Decision{{ID: 1}}}
		if err := b.SyncTick(context.Background(), false); err != nil {
			t.Fatalf("delete error tick failed: %v", err)
		}
		if mockCF.deleteCalls != 1 {
			t.Fatalf("deleteCalls = %d, want 1", mockCF.deleteCalls)
		}
	})

	t.Run("find non-rate-limit error, not-found cleanup, and rate-limit abort", func(t *testing.T) {
		t.Parallel()
		cases := []struct {
			findErr error
			name    string
		}{
			{name: "non-rate-limit error warns", findErr: errors.New("transient lookup error")},
			{name: "not found cleans cache", findErr: nil},
			{name: "rate limit aborts lookup", findErr: &cloudflare.ResponseError{StatusCode: http.StatusTooManyRequests, Message: "limit"}},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				t.Parallel()
				mockCF := &mockCFManager{}
				b, mockCS, target := newSetup(mockCF)
				if err := b.SyncTick(context.Background(), true); err != nil {
					t.Fatalf("startup failed: %v", err)
				}
				mockCS.resp = crowdsec.StreamResponse{
					New: []crowdsec.Decision{{Origin: target.AllowedOrigins[0], Type: target.AllowedDecisionTypes[0], Scope: "Ip", Value: "203.0.113.82", ID: 2}},
				}
				if err := b.SyncTick(context.Background(), false); err != nil {
					t.Fatalf("add failed: %v", err)
				}

				mockCF.findErr = tc.findErr
				mockCS.resp = crowdsec.StreamResponse{Deleted: []crowdsec.Decision{{ID: 2}}}
				if err := b.SyncTick(context.Background(), false); err != nil {
					t.Fatalf("delete tick failed: %v", err)
				}
				if mockCF.findCalls != 1 {
					t.Fatalf("findCalls = %d, want 1", mockCF.findCalls)
				}
			})
		}
	})
}

func TestCooldown_NoOpSiblingPreservesAccountStreak(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var rateLimitB atomic.Bool
		rateLimitB.Store(true)
		var httpCalls atomic.Int32

		transport := roundTripFunc(func(req *http.Request) (*http.Response, error) {
			httpCalls.Add(1)
			if strings.Contains(req.URL.Path, "list-noop-b") && rateLimitB.Load() {
				return httpJSONResponse(http.StatusTooManyRequests, `{"success":false,"errors":[{"code":10040,"message":"quota"}],"messages":[],"result":null}`, ""), nil
			}
			if req.Method == http.MethodPost {
				return httpJSONResponse(http.StatusOK, `{"success":true,"errors":[],"messages":[],"result":{"operation_id":""}}`, ""), nil
			}
			return httpJSONResponse(http.StatusOK, `{"success":true,"errors":[],"messages":[],"result":[]}`, ""), nil
		})
		realCF := cloudflare.NewClient("tok-noop", &http.Client{Transport: transport})
		realCF.SetBaseURL("https://api.example.com/client/v4/")

		sharedType := []string{"noop_act"}
		targetA := config.TargetConfig{
			Name:                 "target-noop-a",
			CFApiToken:           "tok-noop-a",
			CFAccountID:          "shared-noop-account",
			CFListID:             "list-noop-a",
			CFCommentPrefix:      "cs",
			AllowedOrigins:       []string{"noop_alpha"},
			AllowedDecisionTypes: sharedType,
		}
		targetB := config.TargetConfig{
			Name:                 "target-noop-b",
			CFApiToken:           "tok-noop-b",
			CFAccountID:          targetA.CFAccountID,
			CFListID:             "list-noop-b",
			CFCommentPrefix:      "cs",
			AllowedOrigins:       []string{"noop_beta"},
			AllowedDecisionTypes: sharedType,
		}
		mainCfg := config.MainConfig{Targets: []config.TargetConfig{targetA, targetB}, PollInterval: 10 * time.Second}
		mockCS := &mockCSStreamer{
			resp: crowdsec.StreamResponse{
				New: []crowdsec.Decision{
					{Origin: targetB.AllowedOrigins[0], Type: sharedType[0], Scope: "Ip", Value: "192.0.2.90", Scenario: "rate", ID: 1},
				},
			},
		}
		logger := slog.New(slog.NewTextHandler(io.Discard, nil))
		b := bouncer.New(&mainCfg, mockCS, func(string) bouncer.CloudflareListManager { return realCF }, logger)

		if err := b.SyncTick(context.Background(), true); err != nil {
			t.Fatalf("initial tick failed: %v", err)
		}
		if httpCalls.Load() != 2 {
			t.Fatalf("expected initial reconcile for A and 429 for B, httpCalls=%d", httpCalls.Load())
		}

		mockCS.resp = crowdsec.StreamResponse{}
		time.Sleep(35 * time.Second)
		if err := b.SyncTick(context.Background(), false); err != nil {
			t.Fatalf("second tick failed: %v", err)
		}
		if httpCalls.Load() != 3 {
			t.Fatalf("expected no-op A to skip HTTP and B to hit 429 again, httpCalls=%d", httpCalls.Load())
		}

		time.Sleep(40 * time.Second)
		if err := b.SyncTick(context.Background(), false); err != nil {
			t.Fatalf("third tick failed: %v", err)
		}
		if httpCalls.Load() != 3 {
			t.Fatalf("expected 60s exponential account cooldown to stay active at +40s, httpCalls=%d", httpCalls.Load())
		}

		rateLimitB.Store(false)
		time.Sleep(25 * time.Second)
		if err := b.SyncTick(context.Background(), false); err != nil {
			t.Fatalf("recovery tick failed: %v", err)
		}
		if httpCalls.Load() <= 3 {
			t.Fatalf("expected B to recover after 60s cooldown elapsed, httpCalls=%d", httpCalls.Load())
		}
	})
}

func TestReconcileFromCloudflare_StreamingReset(t *testing.T) {
	t.Parallel()

	step := 0
	var deletedBodies []string
	var addedBodies []string
	transport := roundTripFunc(func(req *http.Request) (*http.Response, error) {
		if req.Method == http.MethodGet {
			step++
			switch step {
			case 1:
				return httpJSONResponse(http.StatusOK, `{"success":true,"errors":[],"messages":[],"result":[{"id":"uuid-a","ip":"192.0.2.120"}],"result_info":{"cursors":{"after":"cur-1"}}}`, ""), nil
			case 2:
				return httpJSONResponse(http.StatusBadRequest, `{"success":false,"errors":[{"code":10027,"message":"cursor expired"}],"messages":[],"result":null}`, ""), nil
			case 3:
				return httpJSONResponse(http.StatusOK, `{"success":true,"errors":[],"messages":[],"result":[{"id":"uuid-a","ip":"192.0.2.120"},{"id":"uuid-extra","ip":"192.0.2.121"}],"result_info":{"cursors":{"after":""}}}`, ""), nil
			}
		}
		body, readErr := io.ReadAll(req.Body)
		if readErr != nil {
			return nil, readErr
		}
		if req.Method == http.MethodDelete {
			deletedBodies = append(deletedBodies, string(body))
		}
		if req.Method == http.MethodPost {
			addedBodies = append(addedBodies, string(body))
		}
		return httpJSONResponse(http.StatusOK, `{"success":true,"errors":[],"messages":[],"result":{"operation_id":""}}`, ""), nil
	})

	realCF := cloudflare.NewClient("sample-stream-reconcile", &http.Client{Transport: transport})
	realCF.SetBaseURL("https://api.example.com/client/v4/")
	target := config.TargetConfig{
		Name:                 "target-stream-rec",
		CFApiToken:           "sample-stream-reconcile",
		CFAccountID:          "acc-stream-rec",
		CFListID:             "list-stream-rec",
		CFCommentPrefix:      "cs",
		AllowedOrigins:       []string{"srec_src"},
		AllowedDecisionTypes: []string{"srec_act"},
	}
	mainCfg := config.MainConfig{Targets: []config.TargetConfig{target}, PollInterval: time.Second}
	mockCS := &mockCSStreamer{
		resp: crowdsec.StreamResponse{
			New: []crowdsec.Decision{
				{Origin: target.AllowedOrigins[0], Type: target.AllowedDecisionTypes[0], Scope: "Ip", Value: "192.0.2.120", Scenario: "keep", ID: 1},
			},
		},
	}
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	b := bouncer.New(&mainCfg, mockCS, func(string) bouncer.CloudflareListManager { return realCF }, logger)

	if err := b.SyncTick(context.Background(), true); err != nil {
		t.Fatalf("SyncTick failed: %v", err)
	}
	if len(deletedBodies) != 1 || !strings.Contains(deletedBodies[0], "uuid-extra") || strings.Contains(deletedBodies[0], "uuid-a") {
		t.Fatalf("deletedBodies = %v, want only uuid-extra deleted after cursor reset", deletedBodies)
	}
	if len(addedBodies) != 0 {
		t.Fatalf("addedBodies = %v, want none since uuid-a remained valid", addedBodies)
	}
}
