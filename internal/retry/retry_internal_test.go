package retry

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"
)

type cancelledAfterBackoffContext struct {
	context.Context
	doneProbes int
	errProbes  int
}

func (c *cancelledAfterBackoffContext) Done() <-chan struct{} {
	c.doneProbes++
	if c.doneProbes > 2 {
		return c.Context.Done()
	}
	return nil
}

func (c *cancelledAfterBackoffContext) Err() error {
	c.errProbes++
	if c.errProbes > 1 {
		return c.Context.Err()
	}
	return nil
}

func TestDo_ContextEndedAfterBackoff(t *testing.T) {
	base, cancel := context.WithCancel(context.Background())
	cancel()

	calls := 0
	err := Do(&cancelledAfterBackoffContext{Context: base}, 3, 0, 0, func(_ context.Context) error {
		calls++
		return &hintedError{retryable: true}
	})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("Do() error = %v, want context.Canceled in the chain", err)
	}
	if !strings.Contains(err.Error(), "context ended after 1 attempts (last error: hinted failure)") {
		t.Errorf("error = %q, want the between-attempts cancellation summary", err)
	}
	if calls != 1 {
		t.Errorf("call count = %d, want 1", calls)
	}
}

type hintedError struct {
	delay     time.Duration
	retryable bool
}

func (e *hintedError) Error() string {
	return "hinted failure"
}

func (e *hintedError) IsRetryable() bool {
	return e.retryable
}

func (e *hintedError) RetryAfter() time.Duration {
	return e.delay
}

var randReadCalls int

func mockRandFail(_ []byte) error {
	return errors.New("simulated rand failure")
}

func mockRandZero(b []byte) error {
	for i := range b {
		b[i] = 0
	}
	return nil
}

func mockRandCounter(b []byte) error {
	randReadCalls++
	for i := range b {
		b[i] = 0
	}
	return nil
}

func stubRandRead(t *testing.T, replacement func([]byte) error) {
	t.Helper()

	previous := randRead
	randRead = replacement
	t.Cleanup(func() {
		randRead = previous
	})
}

func TestDefaultRandRead(t *testing.T) {
	var buf [8]byte
	if err := defaultRandRead(buf[:]); err != nil {
		t.Fatalf("defaultRandRead() unexpected error: %v", err)
	}
}

func TestComputeJitter_BaseNonPositive(t *testing.T) {
	if got := computeJitter(0); got != 0 {
		t.Fatalf("computeJitter(0) = %v, want 0", got)
	}
	if got := computeJitter(-1 * time.Second); got != 0 {
		t.Fatalf("computeJitter(-1s) = %v, want 0", got)
	}
}

func TestComputeJitter_RandReadError(t *testing.T) {
	stubRandRead(t, mockRandFail)

	got := computeJitter(10 * time.Millisecond)
	if got != 10*time.Millisecond {
		t.Fatalf("computeJitter() = %v, want 10ms", got)
	}
}

func TestComputeJitter_JitteredNonPositive(t *testing.T) {
	stubRandRead(t, mockRandZero)

	got := computeJitter(1 * time.Nanosecond)
	if got != 1*time.Nanosecond {
		t.Fatalf("computeJitter(1ns) = %v, want 1ns", got)
	}
}

func TestDo_JitterSourceReads(t *testing.T) {
	tests := []struct {
		name      string
		after     time.Duration
		wantReads int
	}{
		{
			name:      "server delay skips the jitter source",
			after:     2 * time.Millisecond,
			wantReads: 0,
		},
		{
			name:      "jittered backoff reads the jitter source once per sleep",
			wantReads: 1,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			stubRandRead(t, mockRandCounter)
			randReadCalls = 0

			calls := 0
			err := Do(context.Background(), 3, time.Millisecond, 5*time.Millisecond, func(_ context.Context) error {
				calls++
				if calls == 1 {
					return &hintedError{delay: tc.after, retryable: true}
				}
				return nil
			})
			if err != nil {
				t.Fatalf("Do() unexpected error: %v", err)
			}
			if calls != 2 {
				t.Errorf("call count = %d, want 2", calls)
			}
			if randReadCalls != tc.wantReads {
				t.Fatalf("jitter source reads = %d, want %d", randReadCalls, tc.wantReads)
			}
		})
	}
}

func TestRequestedDelay(t *testing.T) {
	tests := []struct {
		err       error
		name      string
		wantDelay time.Duration
		wantOK    bool
	}{
		{
			name:      "nil error carries no hint",
			err:       nil,
			wantDelay: 0,
			wantOK:    false,
		},
		{
			name:      "plain error carries no hint",
			err:       errors.New("plain failure"),
			wantDelay: 0,
			wantOK:    false,
		},
		{
			name:      "positive hint is reported",
			err:       &hintedError{delay: 5 * time.Second},
			wantDelay: 5 * time.Second,
			wantOK:    true,
		},
		{
			name:      "zero hint is ignored",
			err:       &hintedError{delay: 0},
			wantDelay: 0,
			wantOK:    false,
		},
		{
			name:      "negative hint is ignored",
			err:       &hintedError{delay: -time.Second},
			wantDelay: -time.Second,
			wantOK:    false,
		},
		{
			name:      "hint is reported through a wrapped error",
			err:       fmt.Errorf("wrapped: %w", &hintedError{delay: 2 * time.Second}),
			wantDelay: 2 * time.Second,
			wantOK:    true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			gotDelay, gotOK := requestedDelay(tc.err)
			if gotDelay != tc.wantDelay || gotOK != tc.wantOK {
				t.Fatalf("requestedDelay() = (%v, %v), want (%v, %v)", gotDelay, gotOK, tc.wantDelay, tc.wantOK)
			}
		})
	}
}
