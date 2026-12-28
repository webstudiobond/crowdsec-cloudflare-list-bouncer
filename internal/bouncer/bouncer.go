// Package bouncer orchestrates decision streaming from CrowdSec LAPI,
// compact state reconciliation, and rate-limit-aware Cloudflare list sync.
package bouncer

import (
	"context"
	"fmt"
	"log/slog"
	"net/netip"
	"slices"
	"time"

	"github.com/webstudiobond/crowdsec-cloudflare-list-bouncer/internal/cloudflare"
	"github.com/webstudiobond/crowdsec-cloudflare-list-bouncer/internal/config"
	"github.com/webstudiobond/crowdsec-cloudflare-list-bouncer/internal/crowdsec"
)

const overlayRefreshInterval = 5 * time.Minute

// CrowdSecStreamer abstracts buffered decision streaming from LAPI.
type CrowdSecStreamer interface {
	StreamDecisions(ctx context.Context, startup bool) (crowdsec.StreamResponse, error)
}

// CrowdSecStreamConsumer abstracts zero-slice streaming consumption from LAPI.
type CrowdSecStreamConsumer interface {
	StreamDecisionsFunc(ctx context.Context, startup bool, onNew, onDeleted func(crowdsec.Decision) error) (crowdsec.StreamStats, error)
}

// CrowdSecDecisionLister abstracts priority-origin overlay queries against /v1/decisions.
type CrowdSecDecisionLister interface {
	ListDecisionsFunc(ctx context.Context, origins []string, onDecision func(crowdsec.Decision) error) (int, error)
}

// CloudflareListManager abstracts account list operations for testing and decoupling.
type CloudflareListManager interface {
	AddItems(ctx context.Context, accountID, listID string, items []cloudflare.ItemPayload) error
	FindItemByIP(ctx context.Context, accountID, listID, ip string) (cloudflare.ListItem, bool, error)
	DeleteItems(ctx context.Context, accountID, listID string, itemIDs []string) error
	ListItems(ctx context.Context, accountID, listID string) ([]cloudflare.ListItem, error)
}

// CloudflareListStreamer abstracts page-by-page streaming of Cloudflare list items.
type CloudflareListStreamer interface {
	ListItemsFunc(ctx context.Context, accountID, listID string, onReset func(), onItem func(cloudflare.ListItem) error) error
}

// Bouncer encapsulates the state, target runners, and cooldowns for synchronization.
type Bouncer struct {
	csClient         CrowdSecStreamer
	logger           *slog.Logger
	state            *decisionState
	accountCooldowns map[string]*cooldownState
	lastOverlayAt    time.Time
	targets          []targetRunner
	overlayOrigins   []string
	cfg              config.MainConfig
	overlayDirty     bool
}

// New constructs an initialized Bouncer with all configured target runners.
func New(cfg *config.MainConfig, csClient CrowdSecStreamer, cfClientFactory func(token string) CloudflareListManager, logger *slog.Logger) *Bouncer {
	runners := make([]targetRunner, 0, len(cfg.Targets))
	for i := range cfg.Targets {
		targetCfg := cfg.Targets[i]
		runners = append(runners, targetRunner{
			cfg:       targetCfg,
			cfClient:  cfClientFactory(targetCfg.CFApiToken),
			logger:    logger.With("target", targetCfg.Name),
			uuidCache: make(map[netip.Prefix]string),
		})
	}

	return &Bouncer{
		cfg:              *cfg,
		csClient:         csClient,
		logger:           logger,
		state:            newDecisionState(),
		accountCooldowns: make(map[string]*cooldownState),
		targets:          runners,
		overlayOrigins:   collectOverlayOrigins(runners),
	}
}

// Run executes the continuous synchronization loop until the context is canceled.
// Any stream failure resets startup to true so missed LAPI deltas are recovered.
func (b *Bouncer) Run(ctx context.Context) error {
	b.logger.Info("starting crowdsec to cloudflare synchronization daemon",
		"targets", len(b.targets),
		"poll_interval", b.cfg.PollInterval,
	)

	startup := true
	ticker := time.NewTicker(b.cfg.PollInterval)
	defer ticker.Stop()

	for {
		if err := b.SyncTick(ctx, startup); err != nil {
			if ctx.Err() == nil {
				b.logger.Error("synchronization tick failed", "error", err)
			}
			startup = true
		} else {
			startup = false
		}

		if ctx.Err() != nil {
			b.logger.Info("shutting down synchronization daemon")
			return nil
		}

		select {
		case <-ctx.Done():
			b.logger.Info("shutting down synchronization daemon")
			return nil
		case <-ticker.C:
		}
	}
}

// SyncTick pulls LAPI updates, refreshes any needed priority overlay, compacts state,
// and synchronizes every target not currently in cooldown.
func (b *Bouncer) SyncTick(ctx context.Context, startup bool) error {
	stats, err := b.pullStream(ctx, startup)
	if err != nil {
		return fmt.Errorf("fetch decisions stream: %w", err)
	}

	if err := b.refreshOverlayIfNeeded(ctx, startup, stats); err != nil {
		return err
	}

	b.state.compactIfNeeded()

	for i := range b.targets {
		if ctx.Err() != nil {
			return fmt.Errorf("sync targets: %w", ctx.Err())
		}
		runner := &b.targets[i]
		if b.isInCooldown(runner, time.Now()) {
			runner.logger.Debug("skipping target during cloudflare cooldown")
			continue
		}

		desired := buildDesiredState(&runner.cfg, b.state)
		b.syncTarget(ctx, runner, desired)
	}

	return nil
}

func (b *Bouncer) pullStream(ctx context.Context, startup bool) (crowdsec.StreamStats, error) {
	if startup {
		b.state.reset()
	}

	if consumer, ok := b.csClient.(CrowdSecStreamConsumer); ok {
		var onDeleted func(crowdsec.Decision) error
		if !startup {
			onDeleted = func(d crowdsec.Decision) error {
				b.state.deleteStream(&d)
				return nil
			}
		}
		stats, err := consumer.StreamDecisionsFunc(
			ctx,
			startup,
			func(d crowdsec.Decision) error {
				b.state.addStream(&d)
				return nil
			},
			onDeleted,
		)
		if err != nil {
			return stats, fmt.Errorf("stream decisions: %w", err)
		}
		return stats, nil
	}

	streamResp, err := b.csClient.StreamDecisions(ctx, startup)
	if err != nil {
		return crowdsec.StreamStats{}, fmt.Errorf("stream decisions: %w", err)
	}

	deletedCount := 0
	if !startup {
		for i := range streamResp.Deleted {
			b.state.deleteStream(&streamResp.Deleted[i])
		}
		deletedCount = len(streamResp.Deleted)
	}
	for i := range streamResp.New {
		b.state.addStream(&streamResp.New[i])
	}

	return crowdsec.StreamStats{
		NewCount:     len(streamResp.New),
		DeletedCount: deletedCount,
	}, nil
}

func (b *Bouncer) refreshOverlayIfNeeded(ctx context.Context, startup bool, stats crowdsec.StreamStats) error {
	if len(b.overlayOrigins) == 0 {
		return nil
	}
	lister, ok := b.csClient.(CrowdSecDecisionLister)
	if !ok {
		return nil
	}

	shouldRefresh := startup || b.overlayDirty || stats.NewCount > 0 || stats.DeletedCount > 0 ||
		b.lastOverlayAt.IsZero() || time.Since(b.lastOverlayAt) >= overlayRefreshInterval
	if !shouldRefresh {
		return nil
	}

	nextID := make(map[int64]overlayKey)
	nextKey := make(map[overlayKey]activeDecision)
	_, err := lister.ListDecisionsFunc(ctx, b.overlayOrigins, func(d crowdsec.Decision) error {
		b.state.addToOverlay(&d, nextID, nextKey)
		return nil
	})
	if err != nil {
		if startup {
			return fmt.Errorf("refresh priority overlay: %w", err)
		}
		b.overlayDirty = true
		b.logger.Warn("failed refreshing priority overlay, retaining previous snapshot", "error", err)
		return nil
	}

	b.state.commitOverlay(nextID, nextKey)
	b.lastOverlayAt = time.Now()
	b.overlayDirty = false
	return nil
}

func collectOverlayOrigins(targets []targetRunner) []string {
	var origins []string
	for i := range targets {
		cfg := &targets[i].cfg
		if cfg.MaxListItems <= 0 && !cfg.HasWildcardOrigin() {
			continue
		}
		for _, origin := range cfg.PriorityOrigins() {
			if !slices.Contains(origins, origin) {
				origins = append(origins, origin)
			}
		}
	}
	slices.Sort(origins)
	return origins
}
