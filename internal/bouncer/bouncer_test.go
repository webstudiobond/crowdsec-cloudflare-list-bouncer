package bouncer_test

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log/slog"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/webstudiobond/crowdsec-cloudflare-list-bouncer/internal/bouncer"
	"github.com/webstudiobond/crowdsec-cloudflare-list-bouncer/internal/cloudflare"
	"github.com/webstudiobond/crowdsec-cloudflare-list-bouncer/internal/config"
	"github.com/webstudiobond/crowdsec-cloudflare-list-bouncer/internal/crowdsec"
)

func TestSyncTick_MultiTargetFiltering(t *testing.T) {
	t.Parallel()

	target1 := config.TargetConfig{
		Name:                 "target-all-local",
		CFApiToken:           "tok-multi-1",
		CFAccountID:          "acc-multi-1",
		CFListID:             "list-multi-1",
		CFCommentPrefix:      "cs",
		AllowedOrigins:       []string{"manual_a"},
		AllowedDecisionTypes: []string{"custom_block"},
	}
	target2 := config.TargetConfig{
		Name:                    "target-detector-only",
		CFApiToken:              "tok-multi-2",
		CFAccountID:             "acc-multi-2",
		CFListID:                "list-multi-2",
		CFCommentPrefix:         "cs",
		AllowedOriginsSet:       map[string]struct{}{"detector_a": {}},
		AllowedDecisionTypesSet: map[string]struct{}{"block_a": {}},
	}

	streamResp := crowdsec.StreamResponse{
		New: []crowdsec.Decision{
			{Origin: "detector_a", Type: "block_a", Scope: "Ip", Value: "192.0.2.51", Scenario: "ssh-bf", ID: 1},
			{Origin: target1.AllowedOrigins[0], Type: target1.AllowedDecisionTypes[0], Scope: "Ip", Value: "2001:db8:1234:5678::1", Scenario: "manual-ban", ID: 2},
			{Origin: "ignored_feed", Type: "captcha", Scope: "Ip", Value: "198.51.100.51", Scenario: "community", ID: 3},
		},
		Deleted: []crowdsec.Decision{
			{Origin: target1.AllowedOrigins[0], Type: target1.AllowedDecisionTypes[0], Scope: "Ip", Value: "198.51.100.50", Scenario: "manual-ban", ID: 4},
		},
	}

	mainCfg := config.MainConfig{
		Targets:      []config.TargetConfig{target1, target2},
		PollInterval: 10 * time.Millisecond,
	}

	mockCS := &mockCSStreamer{resp: streamResp}
	mockCF1 := &mockCFManager{
		listItems: []cloudflare.ListItem{{ID: "uuid-stale-1", IP: "198.51.100.50"}},
	}
	mockCF2 := &mockCFManager{}

	factory := func(token string) bouncer.CloudflareListManager {
		if token == target1.CFApiToken {
			return mockCF1
		}
		return mockCF2
	}

	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	b := bouncer.New(&mainCfg, mockCS, factory, logger)

	if err := b.SyncTick(context.Background(), true); err != nil {
		t.Fatalf("SyncTick failed: %v", err)
	}

	if len(mockCF1.addedItems) != 1 || mockCF1.addedItems[0].IP != "2001:db8:1234:5678::/64" {
		t.Fatalf("target1 addedItems = %+v, want [2001:db8:1234:5678::/64]", mockCF1.addedItems)
	}
	if !slices.Equal(mockCF1.deletedItems, []string{"uuid-stale-1"}) {
		t.Errorf("target1 deletedItems = %v, want [uuid-stale-1]", mockCF1.deletedItems)
	}
	if len(mockCF2.addedItems) != 1 || mockCF2.addedItems[0].IP != streamResp.New[0].Value {
		t.Fatalf("target2 addedItems = %+v, want [%s]", mockCF2.addedItems, streamResp.New[0].Value)
	}
	if len(mockCF2.deletedItems) != 0 {
		t.Errorf("target2 deletedItems = %v, want empty", mockCF2.deletedItems)
	}
}

func newOverlayFixture() (*bouncer.Bouncer, *mockCSFullClient, *mockCFManager, config.TargetConfig) {
	target := config.TargetConfig{
		Name:                 "target-overlay",
		CFApiToken:           "tok-overlay",
		CFAccountID:          "acc-overlay",
		CFListID:             "list-overlay",
		CFCommentPrefix:      "cs",
		AllowedOrigins:       []string{"cli_src", "*"},
		AllowedDecisionTypes: []string{"block_op"},
		MaxListItems:         1,
	}
	mainCfg := config.MainConfig{
		Targets:      []config.TargetConfig{target},
		PollInterval: time.Minute,
	}
	mockCS := &mockCSFullClient{
		streamResp: crowdsec.StreamResponse{
			New: []crowdsec.Decision{
				{Origin: "bulk_feed", Type: target.AllowedDecisionTypes[0], Scope: "Ip", Value: "192.0.2.10", Scenario: "feed", ID: 10},
			},
		},
		overlayDecisions: []crowdsec.Decision{
			{Origin: target.AllowedOrigins[0], Type: target.AllowedDecisionTypes[0], Scope: "Ip", Value: "192.0.2.20", Scenario: "manual", ID: 20},
		},
	}
	mockCF := &mockCFManager{}
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	b := bouncer.New(&mainCfg, mockCS, func(string) bouncer.CloudflareListManager { return mockCF }, logger)
	return b, mockCS, mockCF, target
}

func TestSyncTick_OverlayPeriodicAndDirtyRecovery(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		b, mockCS, mockCF, target := newOverlayFixture()
		mustTick := func(startup bool) {
			t.Helper()
			if err := b.SyncTick(context.Background(), startup); err != nil {
				t.Fatalf("SyncTick(startup=%v) failed: %v", startup, err)
			}
		}

		mustTick(true)
		if mockCS.overlayCalls != 1 || !slices.Equal(mockCS.overlayOrigins, target.AllowedOrigins[:1]) {
			t.Fatalf("overlayCalls=%d origins=%v", mockCS.overlayCalls, mockCS.overlayOrigins)
		}
		if len(mockCF.addedItems) != 1 || mockCF.addedItems[0].IP != mockCS.overlayDecisions[0].Value {
			t.Fatalf("addedItems = %+v, want priority overlay IP", mockCF.addedItems)
		}

		mockCS.streamResp = crowdsec.StreamResponse{Deleted: []crowdsec.Decision{{ID: 999}}}
		mockCS.overlayErr = errors.New("temporary lapi error")
		mustTick(false)
		if mockCS.overlayCalls != 2 || len(mockCF.deletedItems) != 0 {
			t.Fatalf("calls=%d deleted=%v, want 2 and empty", mockCS.overlayCalls, mockCF.deletedItems)
		}

		mockCS.streamResp = crowdsec.StreamResponse{}
		mockCS.overlayErr = nil
		mockCS.overlayDecisions = nil
		mustTick(false)
		if mockCS.overlayCalls != 3 || len(mockCF.addedItems) != 2 {
			t.Fatalf("calls=%d added=%+v, want 3 and 2 items", mockCS.overlayCalls, mockCF.addedItems)
		}

		mustTick(false)
		if mockCS.overlayCalls != 3 {
			t.Fatalf("quiet tick must skip overlay refresh, calls=%d", mockCS.overlayCalls)
		}

		mockCS.overlayErr = errors.New("periodic failure")
		time.Sleep(5 * time.Minute)
		mustTick(false)
		if mockCS.overlayCalls != 4 {
			t.Fatalf("expected periodic overlay refresh, calls=%d", mockCS.overlayCalls)
		}
	})
}

func TestSyncTick_OverlayStartupFailure(t *testing.T) {
	t.Parallel()

	b, mockCS, _, _ := newOverlayFixture()
	mockCS.overlayErr = errors.New("startup overlay failed")
	if err := b.SyncTick(context.Background(), true); err == nil {
		t.Fatal("expected startup overlay error, got nil")
	}
}

func TestSyncTick_OverlaySkippedWithoutLister(t *testing.T) {
	t.Parallel()

	target := config.TargetConfig{
		Name:                 "target-no-lister",
		CFApiToken:           "tok-no-lister",
		CFAccountID:          "acc-no-lister",
		CFListID:             "list-no-lister",
		CFCommentPrefix:      "cs",
		AllowedOrigins:       []string{"pri_src", "fallback_src"},
		AllowedDecisionTypes: []string{"pri_act"},
		MaxListItems:         5,
	}
	mainCfg := config.MainConfig{Targets: []config.TargetConfig{target}, PollInterval: time.Second}
	mockCS := &mockCSStreamer{}
	mockCF := &mockCFManager{}
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	b := bouncer.New(&mainCfg, mockCS, func(string) bouncer.CloudflareListManager { return mockCF }, logger)

	if err := b.SyncTick(context.Background(), true); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestSyncTick_ErrorsAndDefaultNoOverlay(t *testing.T) {
	t.Parallel()

	target := config.TargetConfig{
		Name:                 "target-default",
		CFApiToken:           "tok-default",
		CFAccountID:          "acc-default",
		CFListID:             "list-default",
		CFCommentPrefix:      "cs",
		AllowedOrigins:       []string{"local_a", "local_b"},
		AllowedDecisionTypes: []string{"block_b"},
	}
	mainCfg := config.MainConfig{
		Targets:      []config.TargetConfig{target},
		PollInterval: 10 * time.Millisecond,
	}

	mockCS := &mockCSFullClient{
		streamResp: crowdsec.StreamResponse{
			New: []crowdsec.Decision{
				{Origin: "parser", Type: target.AllowedDecisionTypes[0], Scope: "Ip", Value: "not-an-ip", Scenario: "bad"},
				{Origin: target.AllowedOrigins[0], Type: target.AllowedDecisionTypes[0], Scope: "Range", Value: "10.0.0.0/8", Scenario: "bogon"},
				{Origin: target.AllowedOrigins[0], Type: "captcha", Scope: "Ip", Value: "198.51.100.2", Scenario: "wrong-type"},
			},
		},
	}
	mockCF := &mockCFManager{}
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	b := bouncer.New(&mainCfg, mockCS, func(string) bouncer.CloudflareListManager { return mockCF }, logger)

	if err := b.SyncTick(context.Background(), true); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if mockCS.overlayCalls != 0 {
		t.Fatalf("default config without max_list_items or wildcard must skip overlay, calls=%d", mockCS.overlayCalls)
	}
	if mockCF.addCalls != 0 || mockCF.deleteCalls != 0 {
		t.Fatalf("expected zero mutations, got add=%d delete=%d", mockCF.addCalls, mockCF.deleteCalls)
	}

	mockCS.streamErr = errors.New("stream down")
	if err := b.SyncTick(context.Background(), false); err == nil {
		t.Fatal("expected stream error, got nil")
	}
}

func TestRun_Scenarios(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		mainCfg := config.MainConfig{
			Targets:      []config.TargetConfig{},
			PollInterval: 10 * time.Second,
		}

		mockCS := &mockCSStreamer{
			err:           errors.New("lapi booting"),
			failAfterCall: 1,
		}
		logger := slog.New(slog.NewTextHandler(io.Discard, nil))
		b := bouncer.New(&mainCfg, mockCS, func(string) bouncer.CloudflareListManager { return &mockCFManager{} }, logger)

		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan error, 1)
		go func() {
			done <- b.Run(ctx)
		}()

		time.Sleep(15 * time.Second)
		cancel()

		if err := <-done; err != nil {
			t.Fatalf("Run() unexpected error: %v", err)
		}
		if len(mockCS.startupCalls) < 2 || !mockCS.startupCalls[0] || !mockCS.startupCalls[1] {
			t.Fatalf("startupCalls = %v, want first two calls to be true after initial failure", mockCS.startupCalls)
		}
	})

	synctest.Test(t, func(t *testing.T) {
		mainCfg := config.MainConfig{
			Targets:      []config.TargetConfig{},
			PollInterval: 10 * time.Second,
		}
		mockCS := &mockCSStreamer{}
		logger := slog.New(slog.NewTextHandler(io.Discard, nil))
		b := bouncer.New(&mainCfg, mockCS, func(string) bouncer.CloudflareListManager { return &mockCFManager{} }, logger)

		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan error, 1)
		go func() {
			done <- b.Run(ctx)
		}()

		time.Sleep(15 * time.Second)
		cancel()

		if err := <-done; err != nil {
			t.Fatalf("Run() unexpected error: %v", err)
		}
		if len(mockCS.startupCalls) < 2 || !mockCS.startupCalls[0] || mockCS.startupCalls[1] {
			t.Fatalf("startupCalls = %v, want [true false ...]", mockCS.startupCalls)
		}
	})
}

func TestSyncTick_StartupSkipsDeletedAndDeltaDeletesFirst(t *testing.T) {
	t.Parallel()

	t.Run("streaming consumer passes nil onDeleted on startup", func(t *testing.T) {
		t.Parallel()
		target := config.TargetConfig{
			Name:                 "target-stream-del",
			CFApiToken:           "tok-stream-del",
			CFAccountID:          "acc-stream-del",
			CFListID:             "list-stream-del",
			CFCommentPrefix:      "cs",
			AllowedOrigins:       []string{"sd_src"},
			AllowedDecisionTypes: []string{"sd_act"},
		}
		mainCfg := config.MainConfig{Targets: []config.TargetConfig{target}, PollInterval: time.Second}
		decision := crowdsec.Decision{Origin: target.AllowedOrigins[0], Type: target.AllowedDecisionTypes[0], Scope: "Ip", Value: "192.0.2.71", ID: 1}
		mockCS := &mockCSFullClient{
			streamResp: crowdsec.StreamResponse{New: []crowdsec.Decision{decision}, Deleted: []crowdsec.Decision{decision}},
		}
		mockCF := &mockCFManager{}
		logger := slog.New(slog.NewTextHandler(io.Discard, nil))
		b := bouncer.New(&mainCfg, mockCS, func(string) bouncer.CloudflareListManager { return mockCF }, logger)

		if err := b.SyncTick(context.Background(), true); err != nil {
			t.Fatalf("startup SyncTick failed: %v", err)
		}
		if err := b.SyncTick(context.Background(), false); err != nil {
			t.Fatalf("delta SyncTick failed: %v", err)
		}
		if !slices.Equal(mockCS.deletedCallbacks, []bool{false, true}) {
			t.Fatalf("deletedCallbacks = %v, want [false true]", mockCS.deletedCallbacks)
		}
	})

	t.Run("fallback skips deleted on startup and deletes before new on delta", func(t *testing.T) {
		t.Parallel()
		target := config.TargetConfig{
			Name:                 "target-fallback-del",
			CFApiToken:           "tok-fallback-del",
			CFAccountID:          "acc-fallback-del",
			CFListID:             "list-fallback-del",
			CFCommentPrefix:      "cs",
			AllowedOrigins:       []string{"fb_src"},
			AllowedDecisionTypes: []string{"fb_act"},
		}
		mainCfg := config.MainConfig{Targets: []config.TargetConfig{target}, PollInterval: time.Second}
		decision := crowdsec.Decision{Origin: target.AllowedOrigins[0], Type: target.AllowedDecisionTypes[0], Scope: "Ip", Value: "198.51.100.44", ID: 10}
		mockCS := &mockCSStreamer{
			resp: crowdsec.StreamResponse{New: []crowdsec.Decision{decision}, Deleted: []crowdsec.Decision{decision}},
		}
		mockCF := &mockCFManager{}
		logger := slog.New(slog.NewTextHandler(io.Discard, nil))
		b := bouncer.New(&mainCfg, mockCS, func(string) bouncer.CloudflareListManager { return mockCF }, logger)

		if err := b.SyncTick(context.Background(), true); err != nil {
			t.Fatalf("startup SyncTick failed: %v", err)
		}
		if len(mockCF.addedItems) != 1 || mockCF.addedItems[0].IP != decision.Value {
			t.Fatalf("startup must retain active decision, addedItems=%+v", mockCF.addedItems)
		}
		if err := b.SyncTick(context.Background(), false); err != nil {
			t.Fatalf("delta SyncTick failed: %v", err)
		}
		if mockCF.deleteCalls != 0 {
			t.Fatalf("delta must apply Deleted before New, deleteCalls=%d", mockCF.deleteCalls)
		}
	})
}

func TestSyncTick_AndRun_ContextCanceled(t *testing.T) {
	t.Parallel()

	target := config.TargetConfig{
		Name:                 "target-cancel",
		CFApiToken:           "tok-cancel",
		CFAccountID:          "acc-cancel",
		CFListID:             "list-cancel",
		CFCommentPrefix:      "cs",
		AllowedOrigins:       []string{"cn_src"},
		AllowedDecisionTypes: []string{"cn_act"},
	}
	mainCfg := config.MainConfig{Targets: []config.TargetConfig{target}, PollInterval: time.Second}
	mockCS := &mockCSStreamer{}
	mockCF := &mockCFManager{}
	var logBuf bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&logBuf, nil))
	b := bouncer.New(&mainCfg, mockCS, func(string) bouncer.CloudflareListManager { return mockCF }, logger)

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := b.SyncTick(ctx, true); !errors.Is(err, context.Canceled) {
		t.Fatalf("SyncTick(canceled) err = %v, want context.Canceled", err)
	}
	if mockCF.listCalls != 0 {
		t.Fatalf("expected canceled SyncTick to skip target, listCalls=%d", mockCF.listCalls)
	}

	logBuf.Reset()
	if err := b.Run(ctx); err != nil {
		t.Fatalf("Run(canceled) err = %v, want nil", err)
	}
	if strings.Contains(logBuf.String(), "synchronization tick failed") {
		t.Fatalf("canceled Run must not log tick failure: %s", logBuf.String())
	}
}
