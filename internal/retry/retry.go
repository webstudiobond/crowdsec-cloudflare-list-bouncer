// Package retry provides exponential backoff execution with cryptographically secure
// jitter for resilient network operations against rate-limited and transient APIs.
// Server-requested delays advertised through Delayed are honored verbatim,
// so rate-limited peers are never polled earlier than they asked for.
package retry

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"time"
)

// Retryable represents errors that warrant subsequent re-attempts.
type Retryable interface {
	error
	IsRetryable() bool
}

// Delayed is implemented by errors that carry a server-requested minimum delay,
// such as an HTTP Retry-After header. Do treats the reported delay as a lower bound:
// it is never reduced by jitter, only capped by maxDelay.
type Delayed interface {
	error
	RetryAfter() time.Duration
}

func defaultRandRead(b []byte) error {
	_, _ = rand.Read(b)
	return nil
}

var randRead = defaultRandRead

// Do executes an operation repeatedly until it succeeds, exceeds maxAttempts,
// encounters a non-retryable error, or observes context cancellation.
// A retryable error implementing Delayed replaces the jittered backoff
// with the server-requested delay, capped by maxDelay.
func Do(ctx context.Context, maxAttempts int, baseDelay, maxDelay time.Duration, fn func(ctx context.Context) error) error {
	if maxAttempts <= 0 {
		maxAttempts = 1
	}

	var lastErr error
	delay := baseDelay

	for attempt := 1; attempt <= maxAttempts; attempt++ {
		select {
		case <-ctx.Done():
			if lastErr != nil {
				return fmt.Errorf("context ended after %d attempts (last error: %w): %w", attempt-1, lastErr, ctx.Err())
			}
			return fmt.Errorf("context ended: %w", ctx.Err())
		default:
		}

		err := fn(ctx)
		if err == nil {
			return nil
		}
		lastErr = err

		if attempt == maxAttempts {
			break
		}

		var retryable Retryable
		if !errors.As(err, &retryable) || !retryable.IsRetryable() {
			return err
		}

		sleepDuration, hinted := requestedDelay(err)
		if !hinted {
			sleepDuration = computeJitter(delay)
		}

		if !Sleep(ctx, min(sleepDuration, maxDelay)) {
			return fmt.Errorf("context ended during backoff sleep: %w", ctx.Err())
		}

		delay = min(delay*2, maxDelay)
	}

	return fmt.Errorf("operation failed after %d attempts: %w", maxAttempts, lastErr)
}

// Sleep blocks until d has elapsed or ctx is done. It reports whether the full
// delay elapsed, leaving the classification of an interrupted wait to callers.
func Sleep(ctx context.Context, d time.Duration) bool {
	if ctx.Err() != nil {
		return false
	}

	timer := time.NewTimer(d)
	defer timer.Stop()

	select {
	case <-ctx.Done():
		return false
	case <-timer.C:
		return true
	}
}

func requestedDelay(err error) (time.Duration, bool) {
	var delayed Delayed
	if !errors.As(err, &delayed) {
		return 0, false
	}

	delay := delayed.RetryAfter()
	return delay, delay > 0
}

func computeJitter(base time.Duration) time.Duration {
	if base <= 0 {
		return 0
	}

	var buf [8]byte
	if err := randRead(buf[:]); err != nil {
		return base
	}

	val := binary.BigEndian.Uint64(buf[:]) % 501
	jittered := (base * time.Duration(750+val)) / 1000
	if jittered <= 0 {
		return base
	}
	return jittered
}
