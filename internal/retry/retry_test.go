package retry_test

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/webstudiobond/crowdsec-cloudflare-list-bouncer/internal/retry"
)

type mockRetryableError struct {
	msg       string
	retryable bool
	after     time.Duration
}

func (m *mockRetryableError) Error() string {
	return m.msg
}

func (m *mockRetryableError) IsRetryable() bool {
	return m.retryable
}

func (m *mockRetryableError) RetryAfter() time.Duration {
	return m.after
}

func TestDo(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name        string
		maxAttempts int
		failCount   int
		retryable   bool
		wantErr     bool
		wantCalls   int
	}{
		{
			name:        "immediate success on first try",
			maxAttempts: 3,
			failCount:   0,
			retryable:   false,
			wantErr:     false,
			wantCalls:   1,
		},
		{
			name:        "success after two retryable failures",
			maxAttempts: 4,
			failCount:   2,
			retryable:   true,
			wantErr:     false,
			wantCalls:   3,
		},
		{
			name:        "stops immediately on non-retryable error",
			maxAttempts: 5,
			failCount:   3,
			retryable:   false,
			wantErr:     true,
			wantCalls:   1,
		},
		{
			name:        "fails after reaching maximum attempts",
			maxAttempts: 3,
			failCount:   5,
			retryable:   true,
			wantErr:     true,
			wantCalls:   3,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			calls := 0
			fn := func(_ context.Context) error {
				calls++
				if calls <= tc.failCount {
					return &mockRetryableError{
						msg:       "transient network anomaly",
						retryable: tc.retryable,
					}
				}
				return nil
			}

			ctx := context.Background()
			err := retry.Do(ctx, tc.maxAttempts, 1*time.Millisecond, 5*time.Millisecond, fn)
			if (err != nil) != tc.wantErr {
				t.Fatalf("Do() error = %v, wantErr %v", err, tc.wantErr)
			}
			if calls != tc.wantCalls {
				t.Errorf("call count = %d, want %d", calls, tc.wantCalls)
			}
		})
	}
}

func TestDoContextCancellation(t *testing.T) {
	t.Parallel()

	ctx, cancel := context.WithCancel(context.Background())
	calls := 0

	fn := func(_ context.Context) error {
		calls++
		cancel()
		return &mockRetryableError{
			msg:       "rate limit active",
			retryable: true,
		}
	}

	err := retry.Do(ctx, 5, 50*time.Millisecond, 100*time.Millisecond, fn)
	if err == nil {
		t.Fatal("expected error on cancelled context, got nil")
	}
	if !errors.Is(err, context.Canceled) {
		t.Errorf("expected context.Canceled in error chain, got %v", err)
	}
	if calls != 1 {
		t.Errorf("expected 1 call before cancellation took effect, got %d", calls)
	}
}

func TestDo_MaxAttemptsNormalization(t *testing.T) {
	t.Parallel()

	calls := 0
	err := retry.Do(context.Background(), 0, time.Millisecond, time.Millisecond, func(_ context.Context) error {
		calls++
		return nil
	})
	if err != nil {
		t.Fatalf("Do(maxAttempts=0) unexpected error: %v", err)
	}
	if calls != 1 {
		t.Fatalf("calls = %d, want 1", calls)
	}
}

func TestDo_PreCancelledContext(t *testing.T) {
	t.Parallel()

	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	err := retry.Do(ctx, 3, time.Millisecond, time.Millisecond, func(_ context.Context) error {
		return nil
	})
	if err == nil || !strings.Contains(err.Error(), "context ended: context canceled") {
		t.Fatalf("expected context ended error, got %v", err)
	}
}

func TestDo_ContextCancelledBetweenAttempts(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()

		go func() {
			time.Sleep(250 * time.Microsecond)
			cancel()
		}()

		start := time.Now()
		calls := 0
		err := retry.Do(ctx, 3, time.Hour, time.Hour, func(_ context.Context) error {
			calls++
			return &mockRetryableError{msg: "backoff window active", retryable: true}
		})
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("Do() error = %v, want context.Canceled in chain", err)
		}
		if calls != 1 {
			t.Errorf("call count = %d, want 1", calls)
		}
		if elapsed := time.Since(start); elapsed != 250*time.Microsecond {
			t.Errorf("elapsed = %v, want 250µs", elapsed)
		}
	})
}

func TestDo_RetryAfterHonored(t *testing.T) {
	tests := []struct {
		name        string
		after       time.Duration
		maxDelay    time.Duration
		attempts    int
		failures    int
		wrap        bool
		wantErr     bool
		wantCalls   int
		wantElapsed time.Duration
	}{
		{
			name:        "server delay replaces jittered backoff",
			after:       7 * time.Second,
			maxDelay:    10 * time.Second,
			attempts:    3,
			failures:    1,
			wantCalls:   2,
			wantElapsed: 7 * time.Second,
		},
		{
			name:        "server delay is capped by max delay",
			after:       120 * time.Second,
			maxDelay:    2 * time.Second,
			attempts:    3,
			failures:    1,
			wantCalls:   2,
			wantElapsed: 2 * time.Second,
		},
		{
			name:        "server delay equal to max delay is honored verbatim",
			after:       3 * time.Second,
			maxDelay:    3 * time.Second,
			attempts:    3,
			failures:    1,
			wantCalls:   2,
			wantElapsed: 3 * time.Second,
		},
		{
			name:        "server delay is read through wrapped errors",
			after:       4 * time.Second,
			maxDelay:    10 * time.Second,
			attempts:    3,
			failures:    1,
			wrap:        true,
			wantCalls:   2,
			wantElapsed: 4 * time.Second,
		},
		{
			name:        "server delay is paid before every exhausted attempt",
			after:       2 * time.Second,
			maxDelay:    10 * time.Second,
			attempts:    3,
			failures:    5,
			wantErr:     true,
			wantCalls:   3,
			wantElapsed: 4 * time.Second,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				start := time.Now()
				calls := 0

				err := retry.Do(t.Context(), tc.attempts, time.Millisecond, tc.maxDelay, func(_ context.Context) error {
					calls++
					if calls <= tc.failures {
						hinted := &mockRetryableError{msg: "throttled by remote peer", retryable: true, after: tc.after}
						if tc.wrap {
							return fmt.Errorf("wrapped transport failure: %w", hinted)
						}
						return hinted
					}
					return nil
				})

				if (err != nil) != tc.wantErr {
					t.Fatalf("Do() error = %v, wantErr %v", err, tc.wantErr)
				}
				if calls != tc.wantCalls {
					t.Errorf("call count = %d, want %d", calls, tc.wantCalls)
				}
				if elapsed := time.Since(start); elapsed != tc.wantElapsed {
					t.Errorf("elapsed = %v, want %v", elapsed, tc.wantElapsed)
				}
				if tc.wantErr {
					var delayed retry.Delayed
					if !errors.As(err, &delayed) || delayed.RetryAfter() != tc.after {
						t.Errorf("error chain lost the requested delay: %v", err)
					}
					if !strings.Contains(err.Error(), "operation failed after 3 attempts") {
						t.Errorf("error = %q, want exhausted attempts summary", err)
					}
				}
			})
		})
	}
}

func TestDo_RetryAfterIgnoredWhenNotPositive(t *testing.T) {
	tests := []struct {
		name  string
		after time.Duration
	}{
		{
			name:  "zero delay falls back to jittered backoff",
			after: 0,
		},
		{
			name:  "negative delay falls back to jittered backoff",
			after: -5 * time.Second,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				start := time.Now()
				calls := 0

				err := retry.Do(t.Context(), 3, time.Millisecond, time.Second, func(_ context.Context) error {
					calls++
					if calls == 1 {
						return &mockRetryableError{msg: "burst limit reached", retryable: true, after: tc.after}
					}
					return nil
				})
				if err != nil {
					t.Fatalf("Do() unexpected error: %v", err)
				}
				if calls != 2 {
					t.Errorf("call count = %d, want 2", calls)
				}

				elapsed := time.Since(start)
				if elapsed < 750*time.Microsecond || elapsed > 1250*time.Microsecond {
					t.Errorf("elapsed = %v, want jitter within [750µs, 1250µs]", elapsed)
				}
			})
		})
	}
}

func TestDo_RetryAfterOnNonRetryableError(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		start := time.Now()
		calls := 0
		cause := &mockRetryableError{msg: "quota exhausted", retryable: false, after: time.Hour}

		err := retry.Do(t.Context(), 5, time.Millisecond, 10*time.Second, func(_ context.Context) error {
			calls++
			return cause
		})
		if !errors.Is(err, cause) {
			t.Fatalf("Do() error = %v, want the original non-retryable error", err)
		}
		if calls != 1 {
			t.Errorf("call count = %d, want 1", calls)
		}
		if elapsed := time.Since(start); elapsed != 0 {
			t.Errorf("elapsed = %v, want no wait before returning", elapsed)
		}
	})
}

func TestSleep(t *testing.T) {
	tests := []struct {
		name        string
		delay       time.Duration
		cancelAfter time.Duration
		preCancel   bool
		wantSlept   bool
		wantElapsed time.Duration
	}{
		{
			name:        "full delay elapses",
			delay:       90 * time.Second,
			wantSlept:   true,
			wantElapsed: 90 * time.Second,
		},
		{
			name:        "zero delay returns immediately",
			delay:       0,
			wantSlept:   true,
			wantElapsed: 0,
		},
		{
			name:        "already cancelled context never waits",
			delay:       time.Hour,
			preCancel:   true,
			wantSlept:   false,
			wantElapsed: 0,
		},
		{
			name:        "cancellation interrupts the wait",
			delay:       time.Hour,
			cancelAfter: 30 * time.Second,
			wantSlept:   false,
			wantElapsed: 30 * time.Second,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()

				if tc.preCancel {
					cancel()
				}
				if tc.cancelAfter > 0 {
					go func() {
						time.Sleep(tc.cancelAfter)
						cancel()
					}()
				}

				start := time.Now()
				slept := retry.Sleep(ctx, tc.delay)

				if slept != tc.wantSlept {
					t.Errorf("Sleep() = %v, want %v", slept, tc.wantSlept)
				}
				if elapsed := time.Since(start); elapsed != tc.wantElapsed {
					t.Errorf("elapsed = %v, want %v", elapsed, tc.wantElapsed)
				}
			})
		})
	}
}
