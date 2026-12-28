package bouncer

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/netip"
	"slices"
	"time"

	"github.com/webstudiobond/crowdsec-cloudflare-list-bouncer/internal/cloudflare"
	"github.com/webstudiobond/crowdsec-cloudflare-list-bouncer/internal/config"
	"github.com/webstudiobond/crowdsec-cloudflare-list-bouncer/internal/netutil"
)

const (
	unknownUUIDThreshold = 10
	initialCooldown      = 30 * time.Second
	maxCooldown          = time.Hour
	maxCooldownShift     = 8
	verboseLogLimit      = 20
)

type cooldownState struct {
	until  time.Time
	streak int
}

func (c *cooldownState) isActive(now time.Time) bool {
	return !c.until.IsZero() && now.Before(c.until)
}

func (c *cooldownState) recordRateLimit(now time.Time, retryAfter time.Duration) time.Duration {
	shift := min(c.streak, maxCooldownShift)
	backoff := min(initialCooldown<<shift, maxCooldown)
	wait := max(backoff, retryAfter)
	c.until = now.Add(wait)
	c.streak++
	return wait
}

func (c *cooldownState) reset() {
	c.until = time.Time{}
	c.streak = 0
}

type targetRunner struct {
	cfClient         CloudflareListManager
	logger           *slog.Logger
	uuidCache        map[netip.Prefix]string
	cooldown         cooldownState
	cfg              config.TargetConfig
	cacheInitialized bool
}

func (b *Bouncer) isInCooldown(runner *targetRunner, now time.Time) bool {
	if runner.cooldown.isActive(now) {
		return true
	}
	if acct := b.accountCooldowns[runner.cfg.CFAccountID]; acct != nil && acct.isActive(now) {
		return true
	}
	return false
}

func (b *Bouncer) armCooldown(runner *targetRunner, now time.Time, retryAfter time.Duration) time.Duration {
	targetWait := runner.cooldown.recordRateLimit(now, retryAfter)
	acct := b.accountCooldowns[runner.cfg.CFAccountID]
	if acct == nil {
		acct = &cooldownState{}
		b.accountCooldowns[runner.cfg.CFAccountID] = acct
	}
	acctWait := acct.recordRateLimit(now, retryAfter)
	return max(targetWait, acctWait)
}

func (b *Bouncer) resetCooldown(runner *targetRunner) {
	runner.cooldown.reset()
	if acct := b.accountCooldowns[runner.cfg.CFAccountID]; acct != nil {
		acct.reset()
	}
}

func isRateLimitError(err error) (time.Duration, bool) {
	respErr, ok := errors.AsType[*cloudflare.ResponseError](err)
	if !ok {
		return 0, false
	}
	if respErr.StatusCode == http.StatusTooManyRequests || respErr.HasCode(cloudflare.CodeRateLimited) || respErr.RetryAfter() > 0 {
		return respErr.RetryAfter(), true
	}
	return 0, false
}

func (b *Bouncer) syncTarget(ctx context.Context, runner *targetRunner, desired desiredPlan) {
	var touchedCF bool
	var err error
	if !runner.cacheInitialized {
		err = b.reconcileFromCloudflare(ctx, runner, desired)
		touchedCF = err == nil
	} else {
		touchedCF, err = b.applyIncrementalSync(ctx, runner, desired)
	}

	if err != nil {
		if retryAfter, limited := isRateLimitError(err); limited {
			wait := b.armCooldown(runner, time.Now(), retryAfter)
			runner.logger.Warn("cloudflare rate limit encountered, arming cooldown",
				"cooldown", wait,
				"retry_after", retryAfter,
				"error", err,
			)
			return
		}
		runner.logger.Error("failed synchronizing target", "error", err)
		return
	}

	if touchedCF {
		b.resetCooldown(runner)
	}
}

func (b *Bouncer) reconcileFromCloudflare(ctx context.Context, runner *targetRunner, desired desiredPlan) error {
	newCache, staleIDs, err := scanCloudflareItems(ctx, runner, desired.items)
	if err != nil {
		return err
	}
	toAdd := collectMissingDesired(desired.items, newCache)

	if len(staleIDs) > 0 {
		if err := runner.cfClient.DeleteItems(ctx, runner.cfg.CFAccountID, runner.cfg.CFListID, staleIDs); err != nil {
			runner.cacheInitialized = false
			return fmt.Errorf("delete stale items from target %s: %w", runner.cfg.Name, err)
		}
	}

	if len(toAdd) > 0 {
		if err := runner.cfClient.AddItems(ctx, runner.cfg.CFAccountID, runner.cfg.CFListID, buildItemPayloads(toAdd)); err != nil {
			runner.cacheInitialized = false
			return fmt.Errorf("add reconciled items to target %s: %w", runner.cfg.Name, err)
		}
		for _, item := range toAdd {
			newCache[item.prefix] = ""
		}
	}

	runner.uuidCache = newCache
	runner.cacheInitialized = true
	runner.logger.Info("reconciled cloudflare list",
		"added", len(toAdd),
		"deleted", len(staleIDs),
		"total", len(newCache),
		"capped", desired.capped,
	)
	return nil
}

func scanCloudflareItems(ctx context.Context, runner *targetRunner, desired map[netip.Prefix]desiredItem) (newCache map[netip.Prefix]string, staleIDs []string, err error) {
	newCache = make(map[netip.Prefix]string, len(desired))
	if streamer, ok := runner.cfClient.(CloudflareListStreamer); ok {
		err = streamer.ListItemsFunc(
			ctx,
			runner.cfg.CFAccountID,
			runner.cfg.CFListID,
			func() {
				clear(newCache)
				staleIDs = staleIDs[:0]
			},
			func(item cloudflare.ListItem) error {
				classifyCloudflareItem(item, desired, newCache, &staleIDs)
				return nil
			},
		)
		if err != nil {
			return nil, nil, fmt.Errorf("list cloudflare items for target %s: %w", runner.cfg.Name, err)
		}
		return newCache, staleIDs, nil
	}

	existing, listErr := runner.cfClient.ListItems(ctx, runner.cfg.CFAccountID, runner.cfg.CFListID)
	if listErr != nil {
		return nil, nil, fmt.Errorf("list cloudflare items for target %s: %w", runner.cfg.Name, listErr)
	}
	for _, item := range existing {
		classifyCloudflareItem(item, desired, newCache, &staleIDs)
	}
	return newCache, staleIDs, nil
}

func classifyCloudflareItem(item cloudflare.ListItem, desired map[netip.Prefix]desiredItem, newCache map[netip.Prefix]string, staleIDs *[]string) {
	prefix, ok := netutil.ParseCanonicalPrefix(item.IP)
	_, wanted := desired[prefix]
	_, dup := newCache[prefix]
	if !ok || !wanted || dup {
		if item.ID != "" {
			*staleIDs = append(*staleIDs, item.ID)
		}
		return
	}
	newCache[prefix] = item.ID
}

func collectMissingDesired(desired map[netip.Prefix]desiredItem, present map[netip.Prefix]string) []desiredItem {
	toAdd := make([]desiredItem, 0, len(desired))
	for prefix, item := range desired {
		if _, exists := present[prefix]; !exists {
			toAdd = append(toAdd, item)
		}
	}
	slices.SortFunc(toAdd, func(a, b desiredItem) int {
		return comparePrefixes(a.prefix, b.prefix)
	})
	return toAdd
}

func buildItemPayloads(items []desiredItem) []cloudflare.ItemPayload {
	payloads := make([]cloudflare.ItemPayload, len(items))
	for i, item := range items {
		payloads[i] = cloudflare.ItemPayload{
			IP:      netutil.FormatPrefix(item.prefix),
			Comment: item.comment,
		}
	}
	return payloads
}

func (b *Bouncer) applyIncrementalSync(ctx context.Context, runner *targetRunner, desired desiredPlan) (bool, error) {
	toAdd, toDelete := computeIncrementalDiff(desired.items, runner.uuidCache)
	if len(toAdd) == 0 && len(toDelete) == 0 {
		return false, nil
	}

	var knownIDs []string
	var knownPrefixes []netip.Prefix
	var unknownPrefixes []netip.Prefix

	for _, prefix := range toDelete {
		if uuid := runner.uuidCache[prefix]; uuid != "" {
			knownIDs = append(knownIDs, uuid)
			knownPrefixes = append(knownPrefixes, prefix)
			continue
		}
		unknownPrefixes = append(unknownPrefixes, prefix)
	}

	if len(unknownPrefixes) > unknownUUIDThreshold {
		if err := b.reconcileFromCloudflare(ctx, runner, desired); err != nil {
			return false, err
		}
		return true, nil
	}

	resolvedIDs, resolvedPrefixes, touchedCF, err := resolveUnknownUUIDs(ctx, runner, unknownPrefixes)
	if err != nil {
		return false, err
	}
	knownIDs = append(knownIDs, resolvedIDs...)
	knownPrefixes = append(knownPrefixes, resolvedPrefixes...)

	if len(knownIDs) > 0 {
		if err := runner.cfClient.DeleteItems(ctx, runner.cfg.CFAccountID, runner.cfg.CFListID, knownIDs); err != nil {
			runner.cacheInitialized = false
			return false, fmt.Errorf("delete items from target %s: %w", runner.cfg.Name, err)
		}
		for _, prefix := range knownPrefixes {
			delete(runner.uuidCache, prefix)
		}
		touchedCF = true
		logIncrementalDeletions(ctx, runner, knownPrefixes)
	}

	if len(toAdd) > 0 {
		if err := runner.cfClient.AddItems(ctx, runner.cfg.CFAccountID, runner.cfg.CFListID, buildItemPayloads(toAdd)); err != nil {
			runner.cacheInitialized = false
			return false, fmt.Errorf("add items to target %s: %w", runner.cfg.Name, err)
		}
		for _, item := range toAdd {
			runner.uuidCache[item.prefix] = ""
		}
		touchedCF = true
		logIncrementalAdditions(ctx, runner, toAdd)
	}

	return touchedCF, nil
}

func resolveUnknownUUIDs(ctx context.Context, runner *targetRunner, prefixes []netip.Prefix) (ids []string, resolved []netip.Prefix, succeeded bool, err error) {
	for _, prefix := range prefixes {
		ipStr := netutil.FormatPrefix(prefix)
		item, found, findErr := runner.cfClient.FindItemByIP(ctx, runner.cfg.CFAccountID, runner.cfg.CFListID, ipStr)
		if findErr != nil {
			if _, limited := isRateLimitError(findErr); limited {
				return nil, nil, false, fmt.Errorf("find item %s in target %s: %w", ipStr, runner.cfg.Name, findErr)
			}
			runner.logger.Warn("failed searching item by IP for deletion", "ip", ipStr, "error", findErr)
			continue
		}
		succeeded = true
		if !found {
			runner.logger.Debug("item not found in cloudflare list, already removed", "ip", ipStr)
			delete(runner.uuidCache, prefix)
			continue
		}
		ids = append(ids, item.ID)
		resolved = append(resolved, prefix)
	}

	return ids, resolved, succeeded, nil
}

func logIncrementalAdditions(ctx context.Context, runner *targetRunner, items []desiredItem) {
	if len(items) > verboseLogLimit {
		runner.logger.Info("added IPs to cloudflare list", "count", len(items))
		if !runner.logger.Enabled(ctx, slog.LevelDebug) {
			return
		}
		for _, item := range items {
			runner.logger.Debug("added IP to cloudflare list",
				"ip", netutil.FormatPrefix(item.prefix),
				"origin", item.origin,
				"reason", item.scenario,
			)
		}
		return
	}

	for _, item := range items {
		runner.logger.Info("added IP to cloudflare list",
			"ip", netutil.FormatPrefix(item.prefix),
			"origin", item.origin,
			"reason", item.scenario,
		)
	}
}

func logIncrementalDeletions(ctx context.Context, runner *targetRunner, prefixes []netip.Prefix) {
	if len(prefixes) > verboseLogLimit {
		runner.logger.Info("removed IPs from cloudflare list", "count", len(prefixes))
		if !runner.logger.Enabled(ctx, slog.LevelDebug) {
			return
		}
		for _, prefix := range prefixes {
			runner.logger.Debug("removed IP from cloudflare list", "ip", netutil.FormatPrefix(prefix))
		}
		return
	}

	for _, prefix := range prefixes {
		runner.logger.Info("removed IP from cloudflare list", "ip", netutil.FormatPrefix(prefix))
	}
}
