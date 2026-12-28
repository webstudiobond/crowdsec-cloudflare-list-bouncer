package cloudflare

import (
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"
)

func TestIsExpiredCursor(t *testing.T) {
	tests := []struct {
		err  error
		name string
		want bool
	}{
		{
			err:  nil,
			name: "nil error",
			want: false,
		},
		{
			err:  errors.New("cursor expired"),
			name: "plain error mentioning cursors",
			want: false,
		},
		{
			err:  wrappedResponseError(http.StatusBadRequest, "", APIError{Code: CodeExpiredCursor, Message: "stale page token"}),
			name: "bad request with the expired cursor code",
			want: true,
		},
		{
			err:  wrappedResponseError(http.StatusBadRequest, "", APIError{Code: 1000, Message: "Invalid cursor supplied"}),
			name: "bad request with a cursor message but no code",
			want: true,
		},
		{
			err:  wrappedResponseError(http.StatusBadRequest, "The requested CURSOR is no longer valid"),
			name: "bad request with a cursor message in the plain body",
			want: true,
		},
		{
			err:  wrappedResponseError(http.StatusBadRequest, "", APIError{Code: 1000, Message: "missing required parameter"}),
			name: "bad request with an unrelated message",
			want: false,
		},
		{
			err:  wrappedResponseError(http.StatusInternalServerError, "", APIError{Code: CodeExpiredCursor, Message: "cursor"}),
			name: "server error with a cursor message",
			want: false,
		},
		{
			err:  wrappedResponseError(http.StatusOK, "cursor expired"),
			name: "success status with a cursor message",
			want: false,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := isExpiredCursor(tc.err); got != tc.want {
				t.Fatalf("isExpiredCursor(%v) = %v, want %v", tc.err, got, tc.want)
			}
		})
	}
}

func TestResponseError_IsRetryableWithDelay(t *testing.T) {
	tests := []struct {
		err           *ResponseError
		name          string
		wantRetryable bool
	}{
		{
			err:           &ResponseError{StatusCode: http.StatusTooManyRequests, retryAfter: 29 * time.Second},
			name:          "rate limit just inside the budget is retryable",
			wantRetryable: true,
		},
		{
			err:           &ResponseError{StatusCode: http.StatusTooManyRequests, retryAfter: 30 * time.Second},
			name:          "rate limit at the budget is retryable",
			wantRetryable: true,
		},
		{
			err:           &ResponseError{StatusCode: http.StatusTooManyRequests, retryAfter: 30*time.Second + time.Nanosecond},
			name:          "rate limit just beyond the budget is not retryable",
			wantRetryable: false,
		},
		{
			err:           &ResponseError{StatusCode: http.StatusServiceUnavailable, retryAfter: time.Hour},
			name:          "maintenance window on a server error is not retryable",
			wantRetryable: false,
		},
		{
			err:           &ResponseError{StatusCode: http.StatusServiceUnavailable, retryAfter: time.Second},
			name:          "short maintenance delay on a server error is retryable",
			wantRetryable: true,
		},
		{
			err: &ResponseError{
				StatusCode: http.StatusTooManyRequests,
				Errors:     []APIError{{Code: CodeRateLimited}},
				retryAfter: time.Second,
			},
			name:          "quota code wins over a short delay",
			wantRetryable: false,
		},
		{
			err:           &ResponseError{StatusCode: http.StatusBadRequest, retryAfter: time.Second},
			name:          "client error is not retryable regardless of delay",
			wantRetryable: false,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := tc.err.IsRetryable(); got != tc.wantRetryable {
				t.Errorf("IsRetryable() = %v, want %v", got, tc.wantRetryable)
			}
			if tc.err.RetryAfter() != tc.err.retryAfter {
				t.Errorf("RetryAfter() = %v, want %v", tc.err.RetryAfter(), tc.err.retryAfter)
			}
		})
	}
}

func TestResponseError_ErrorIncludesRetryAfter(t *testing.T) {
	responseErr := &ResponseError{
		StatusCode: http.StatusTooManyRequests,
		Errors:     []APIError{{Code: 10013, Message: "operation pending"}},
		retryAfter: 31 * time.Second,
	}

	want := "cloudflare api status 429: [10013] operation pending (retry after 31s)"
	if got := responseErr.Error(); got != want {
		t.Fatalf("Error() = %q, want %q", got, want)
	}
}

func TestNewResponseError(t *testing.T) {
	tests := []struct {
		name           string
		body           string
		retryAfter     string
		wantMessage    string
		wantCodes      []int
		status         int
		wantRetryAfter time.Duration
	}{
		{
			name:      "structured errors are extracted",
			body:      `{"success":false,"errors":[{"code":1000,"message":"bad input"},{"code":1001,"message":"missing field"}],"messages":[],"result":null}`,
			status:    http.StatusBadRequest,
			wantCodes: []int{1000, 1001},
		},
		{
			name:        "plain text body is trimmed",
			body:        "  upstream failure  ",
			status:      http.StatusBadGateway,
			wantMessage: "upstream failure",
		},
		{
			name:        "oversized body is truncated",
			body:        strings.Repeat("z", maxErrorBodyBytes+10),
			status:      http.StatusBadGateway,
			wantMessage: strings.Repeat("z", maxErrorBodyBytes),
		},
		{
			name:      "oversized structured message is truncated",
			body:      apiErrorBody(1000, strings.Repeat("m", maxErrorBodyBytes+25)),
			status:    http.StatusBadRequest,
			wantCodes: []int{1000},
		},
		{
			name:           "retry-after delta-seconds is recorded",
			body:           apiErrorBody(10013, "operation pending"),
			retryAfter:     "7",
			status:         http.StatusTooManyRequests,
			wantCodes:      []int{10013},
			wantRetryAfter: 7 * time.Second,
		},
		{
			name:       "retry-after garbage is ignored",
			body:       apiErrorBody(10013, "operation pending"),
			retryAfter: "later",
			status:     http.StatusTooManyRequests,
			wantCodes:  []int{10013},
		},
		{
			name:   "empty body yields an empty message",
			body:   "",
			status: http.StatusForbidden,
		},
		{
			name:        "envelope without errors falls back to the raw body",
			body:        emptyFailureBody(),
			status:      http.StatusBadRequest,
			wantMessage: emptyFailureBody(),
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			header := make(http.Header)
			if tc.retryAfter != "" {
				header.Set("Retry-After", tc.retryAfter)
			}

			got := newResponseError(&http.Response{StatusCode: tc.status, Header: header}, []byte(tc.body))

			if got.StatusCode != tc.status {
				t.Errorf("StatusCode = %d, want %d", got.StatusCode, tc.status)
			}
			if got.Message != tc.wantMessage {
				t.Errorf("Message = %q, want %q", got.Message, tc.wantMessage)
			}
			if got.RetryAfter() != tc.wantRetryAfter {
				t.Errorf("RetryAfter() = %v, want %v", got.RetryAfter(), tc.wantRetryAfter)
			}
			if len(got.Errors) != len(tc.wantCodes) {
				t.Fatalf("error count = %d, want %d", len(got.Errors), len(tc.wantCodes))
			}
			for i, apiErr := range got.Errors {
				if len(apiErr.Message) > maxErrorBodyBytes {
					t.Errorf("Errors[%d].Message length = %d, want at most %d", i, len(apiErr.Message), maxErrorBodyBytes)
				}
			}
			for _, code := range tc.wantCodes {
				if !got.HasCode(code) {
					t.Errorf("error %q is missing code %d", got, code)
				}
			}
		})
	}
}
