package cloudflare_test

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/webstudiobond/crowdsec-cloudflare-list-bouncer/internal/cloudflare"
)

func TestWaitForOperation_PollsUntilCompleted(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		client, transport := newScriptedClient(
			jsonResponse(http.StatusOK, operationAccepted("op-completed")),
			jsonResponse(http.StatusOK, operationResult("op-completed", "pending", "")),
			jsonResponse(http.StatusOK, operationResult("op-completed", "running", "")),
			jsonResponse(http.StatusOK, operationResult("op-completed", "completed", "")),
		)

		start := time.Now()
		err := client.AddItems(t.Context(), "acc-operations", "list-operations", []cloudflare.ItemPayload{{IP: "192.0.2.101"}})
		if err != nil {
			t.Fatalf("AddItems() unexpected error: %v", err)
		}
		if elapsed := time.Since(start); elapsed != time.Second {
			t.Errorf("elapsed = %v, want two poll intervals", elapsed)
		}

		listPath := "accounts/acc-operations/rules/lists/list-operations"
		operationPath := "accounts/acc-operations/rules/lists/bulk_operations/op-completed"
		assertRequests(t, transport, "POST "+listPath+"/items", "GET "+operationPath, "GET "+operationPath, "GET "+operationPath)
	})
}

func TestWaitForOperation_FailedOperation(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		client, transport := newScriptedClient(
			jsonResponse(http.StatusOK, operationAccepted("op-failed")),
			jsonResponse(http.StatusOK, operationResult("op-failed", "failed", "duplicate item rejected")),
		)

		start := time.Now()
		err := client.AddItems(t.Context(), "acc-operations", "list-operations", []cloudflare.ItemPayload{{IP: "192.0.2.102"}})
		if !errors.Is(err, cloudflare.ErrOperationFailed) {
			t.Fatalf("AddItems() error = %v, want ErrOperationFailed", err)
		}
		if !strings.Contains(err.Error(), "op-failed") || !strings.Contains(err.Error(), "duplicate item rejected") {
			t.Errorf("error = %q, want the operation id and the reported reason", err)
		}
		if elapsed := time.Since(start); elapsed != 0 {
			t.Errorf("elapsed = %v, want no polling before a terminal status", elapsed)
		}
		if got := len(transport.requests); got != 2 {
			t.Errorf("request count = %d, want 2", got)
		}
	})
}

func TestWaitForOperation_FailedWithoutDetails(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		client, _ := newScriptedClient(
			jsonResponse(http.StatusOK, operationAccepted("op-failed-quiet")),
			jsonResponse(http.StatusOK, operationResult("op-failed-quiet", "failed", "")),
		)

		err := client.AddItems(t.Context(), "acc-operations", "list-operations", []cloudflare.ItemPayload{{IP: "192.0.2.103"}})
		if !errors.Is(err, cloudflare.ErrOperationFailed) || !strings.Contains(err.Error(), "no error details reported") {
			t.Fatalf("AddItems() error = %v, want ErrOperationFailed with a fallback reason", err)
		}
	})
}

func TestWaitForOperation_UnknownStatusKeepsPolling(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		client, transport := newScriptedClient(
			jsonResponse(http.StatusOK, operationAccepted("op-unknown")),
			jsonResponse(http.StatusOK, operationResult("op-unknown", "concluded", "")),
			jsonResponse(http.StatusOK, operationResult("op-unknown", "", "")),
			jsonResponse(http.StatusOK, operationResult("op-unknown", "completed", "")),
		)

		start := time.Now()
		err := client.AddItems(t.Context(), "acc-operations", "list-operations", []cloudflare.ItemPayload{{IP: "192.0.2.104"}})
		if err != nil {
			t.Fatalf("AddItems() unexpected error: %v", err)
		}
		if elapsed := time.Since(start); elapsed != time.Second {
			t.Errorf("elapsed = %v, want two poll intervals", elapsed)
		}
		if got := len(transport.requests); got != 4 {
			t.Errorf("request count = %d, want 4", got)
		}
	})
}

func TestWaitForOperation_TimesOut(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		client, transport := newScriptedClient(jsonResponse(http.StatusOK, operationAccepted("op-timeout")))
		transport.fallback = jsonResponse(http.StatusOK, operationResult("op-timeout", "pending", ""))

		start := time.Now()
		err := client.AddItems(t.Context(), "acc-operations", "list-operations", []cloudflare.ItemPayload{{IP: "192.0.2.105"}})
		if !errors.Is(err, cloudflare.ErrOperationTimeout) || !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("AddItems() error = %v, want ErrOperationTimeout wrapping the deadline", err)
		}
		if !strings.Contains(err.Error(), "op-timeout") || !strings.Contains(err.Error(), `"pending"`) {
			t.Errorf("error = %q, want the operation id and the last seen status", err)
		}
		if elapsed := time.Since(start); elapsed != time.Minute {
			t.Errorf("elapsed = %v, want the operation timeout", elapsed)
		}
		polls := len(transport.requests) - 1
		if polls < 120 || polls > 121 {
			t.Errorf("poll count = %d, want 120 polls with an optional final one coinciding with the deadline", polls)
		}
	})
}

func TestWaitForOperation_ParentContextEnds(t *testing.T) {
	tests := []struct {
		wantErr    error
		name       string
		timeout    time.Duration
		cancelAt   time.Duration
		wantTiming time.Duration
	}{
		{
			name:       "parent deadline is reported as a context error",
			timeout:    5250 * time.Millisecond,
			wantErr:    context.DeadlineExceeded,
			wantTiming: 5250 * time.Millisecond,
		},
		{
			name:       "parent cancellation ends the wait immediately",
			cancelAt:   2250 * time.Millisecond,
			wantErr:    context.Canceled,
			wantTiming: 2250 * time.Millisecond,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				client, transport := newScriptedClient(jsonResponse(http.StatusOK, operationAccepted("op-parent")))
				transport.fallback = jsonResponse(http.StatusOK, operationResult("op-parent", "pending", ""))

				var ctx context.Context
				var cancel context.CancelFunc
				if tc.timeout > 0 {
					ctx, cancel = context.WithTimeout(t.Context(), tc.timeout)
				} else {
					ctx, cancel = context.WithCancel(t.Context())
				}
				defer cancel()
				if tc.cancelAt > 0 {
					go func() {
						time.Sleep(tc.cancelAt)
						cancel()
					}()
				}

				start := time.Now()
				err := client.AddItems(ctx, "acc-operations", "list-operations", []cloudflare.ItemPayload{{IP: "192.0.2.106"}})
				if !errors.Is(err, tc.wantErr) {
					t.Fatalf("AddItems() error = %v, want %v in the chain", err, tc.wantErr)
				}
				if errors.Is(err, cloudflare.ErrOperationTimeout) {
					t.Errorf("error = %v, a parent context ending must not be reported as an operation timeout", err)
				}
				if elapsed := time.Since(start); elapsed != tc.wantTiming {
					t.Errorf("elapsed = %v, want %v", elapsed, tc.wantTiming)
				}
			})
		})
	}
}

func TestWaitForOperation_StatusPollFailure(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		client, transport := newScriptedClient(jsonResponse(http.StatusOK, operationAccepted("op-poll-failure")))
		transport.fallback = jsonResponse(http.StatusInternalServerError, apiErrorBody(11000, "internal error"))

		err := client.AddItems(t.Context(), "acc-operations", "list-operations", []cloudflare.ItemPayload{{IP: "192.0.2.107"}})
		if err == nil || errors.Is(err, cloudflare.ErrOperationTimeout) {
			t.Fatalf("AddItems() error = %v, want a status poll failure rather than a timeout", err)
		}
		if !strings.Contains(err.Error(), "wait for bulk operation op-poll-failure") {
			t.Errorf("error = %q, want the operation context", err)
		}
		if got := len(transport.requests); got != 6 {
			t.Errorf("request count = %d, want the mutation plus 5 retried polls", got)
		}
	})
}

func TestWaitForOperation_StatusPollRateLimited(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		client, transport := newScriptedClient(
			jsonResponse(http.StatusOK, operationAccepted("op-poll-limited")),
			withRetryAfter(jsonResponse(http.StatusTooManyRequests, apiErrorBody(10013, "slow down")), "3"),
			jsonResponse(http.StatusOK, operationResult("op-poll-limited", "completed", "")),
		)

		start := time.Now()
		err := client.AddItems(t.Context(), "acc-operations", "list-operations", []cloudflare.ItemPayload{{IP: "192.0.2.108"}})
		if err != nil {
			t.Fatalf("AddItems() unexpected error: %v", err)
		}
		if elapsed := time.Since(start); elapsed != 3*time.Second {
			t.Errorf("elapsed = %v, want the requested delay", elapsed)
		}
		if got := len(transport.requests); got != 3 {
			t.Errorf("request count = %d, want 3", got)
		}
	})
}

func TestWaitForOperation_OversizedFailureReasonIsCapped(t *testing.T) {
	client, _ := newScriptedClient(
		jsonResponse(http.StatusOK, operationAccepted("op-failed-oversized")),
		jsonResponse(http.StatusOK, operationResult("op-failed-oversized", "failed", strings.Repeat("r", 10*1024))),
	)

	err := client.AddItems(t.Context(), "acc-operations", "list-operations", []cloudflare.ItemPayload{{IP: "192.0.2.109"}})
	if !errors.Is(err, cloudflare.ErrOperationFailed) {
		t.Fatalf("AddItems() error = %v, want ErrOperationFailed", err)
	}
	if got := len(err.Error()); got > 4096+128 {
		t.Errorf("error length = %d, want the failure reason capped at 4096 bytes", got)
	}
	if !strings.Contains(err.Error(), strings.Repeat("r", 4096)) {
		t.Errorf("error = %.64q, want the capped reason to stay visible", err.Error())
	}
}
