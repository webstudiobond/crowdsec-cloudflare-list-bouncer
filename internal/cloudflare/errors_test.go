package cloudflare_test

import (
	"errors"
	"net/http"
	"strings"
	"testing"

	"github.com/webstudiobond/crowdsec-cloudflare-list-bouncer/internal/cloudflare"
)

func TestResponseError_StructuredMessagesAreCapped(t *testing.T) {
	client, _ := newScriptedClient(jsonResponse(http.StatusBadRequest, apiErrorBody(1000, strings.Repeat("m", 10*1024))))

	err := client.TestConnection(t.Context(), "acc-error-cap", "list-error-cap")
	if err == nil {
		t.Fatal("TestConnection() expected error, got nil")
	}

	var responseErr *cloudflare.ResponseError
	if !errors.As(err, &responseErr) || !responseErr.HasCode(1000) {
		t.Fatalf("TestConnection() error = %.128q, want code 1000 in the chain", err.Error())
	}
	if got := len(responseErr.Errors[0].Message); got != 4096 {
		t.Errorf("structured message length = %d, want 4096", got)
	}
	if got := len(err.Error()); got > 4096+128 {
		t.Errorf("error length = %d, want the message capped at 4096 bytes", got)
	}
}

func TestResponseError_Error(t *testing.T) {
	t.Parallel()

	tests := []struct {
		err        *cloudflare.ResponseError
		name       string
		wantSubstr string
	}{
		{
			err: &cloudflare.ResponseError{
				StatusCode: http.StatusBadRequest,
				Errors: []cloudflare.APIError{
					{Code: 1000, Message: "invalid parameter value"},
					{Code: 1001, Message: "missing required body attribute"},
				},
			},
			name:       "multiple api errors",
			wantSubstr: "cloudflare api status 400: [1000] invalid parameter value; [1001] missing required body attribute",
		},
		{
			err: &cloudflare.ResponseError{
				StatusCode: http.StatusUnauthorized,
				Errors: []cloudflare.APIError{
					{Code: 1003, Message: "bad credentials provided"},
				},
			},
			name:       "single api error",
			wantSubstr: "cloudflare api status 401: [1003] bad credentials provided",
		},
		{
			err: &cloudflare.ResponseError{
				StatusCode: http.StatusBadGateway,
				Message:    "upstream gateway timeout occurred",
			},
			name:       "fallback to plain message",
			wantSubstr: "cloudflare api status 502: upstream gateway timeout occurred",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			got := tc.err.Error()
			if !strings.Contains(got, tc.wantSubstr) {
				t.Fatalf("Error() = %q, want substr %q", got, tc.wantSubstr)
			}
		})
	}
}

func TestResponseError_HasCode(t *testing.T) {
	t.Parallel()

	tests := []struct {
		err  *cloudflare.ResponseError
		name string
		code int
		want bool
	}{
		{
			err: &cloudflare.ResponseError{
				Errors: []cloudflare.APIError{{Code: 10040}, {Code: 10013}},
			},
			name: "first listed code",
			code: 10040,
			want: true,
		},
		{
			err: &cloudflare.ResponseError{
				Errors: []cloudflare.APIError{{Code: 10040}, {Code: 10013}},
			},
			name: "last listed code",
			code: 10013,
			want: true,
		},
		{
			err: &cloudflare.ResponseError{
				Errors: []cloudflare.APIError{{Code: 10040}},
			},
			name: "absent code",
			code: 10027,
			want: false,
		},
		{
			err:  &cloudflare.ResponseError{Message: "plain gateway failure"},
			name: "no structured errors",
			code: 10040,
			want: false,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			if got := tc.err.HasCode(tc.code); got != tc.want {
				t.Errorf("HasCode(%d) = %v, want %v", tc.code, got, tc.want)
			}
		})
	}
}

func TestResponseError_IsRetryable(t *testing.T) {
	t.Parallel()

	tests := []struct {
		err           *cloudflare.ResponseError
		name          string
		wantRetryable bool
	}{
		{
			err:           &cloudflare.ResponseError{StatusCode: http.StatusTooManyRequests},
			name:          "rate limited 429 is retryable",
			wantRetryable: true,
		},
		{
			err:           &cloudflare.ResponseError{StatusCode: http.StatusServiceUnavailable},
			name:          "server error 503 is retryable",
			wantRetryable: true,
		},
		{
			err:           &cloudflare.ResponseError{StatusCode: http.StatusBadGateway},
			name:          "server error 502 is retryable",
			wantRetryable: true,
		},
		{
			err:           &cloudflare.ResponseError{StatusCode: http.StatusBadRequest},
			name:          "client error 400 is not retryable",
			wantRetryable: false,
		},
		{
			err:           &cloudflare.ResponseError{StatusCode: http.StatusUnauthorized},
			name:          "client error 401 is not retryable",
			wantRetryable: false,
		},
		{
			err:           &cloudflare.ResponseError{StatusCode: http.StatusNotFound},
			name:          "client error 404 is not retryable",
			wantRetryable: false,
		},
		{
			err:           &cloudflare.ResponseError{StatusCode: http.StatusOK},
			name:          "2xx envelope error is not retryable",
			wantRetryable: false,
		},
		{
			err: &cloudflare.ResponseError{
				StatusCode: http.StatusTooManyRequests,
				Errors:     []cloudflare.APIError{{Code: cloudflare.CodeRateLimited, Message: "too many list modifications"}},
			},
			name:          "list quota code on 429 is not retryable",
			wantRetryable: false,
		},
		{
			err: &cloudflare.ResponseError{
				StatusCode: http.StatusInternalServerError,
				Errors:     []cloudflare.APIError{{Code: cloudflare.CodeRateLimited}},
			},
			name:          "list quota code on a server error is not retryable",
			wantRetryable: false,
		},
		{
			err: &cloudflare.ResponseError{
				StatusCode: http.StatusTooManyRequests,
				Errors:     []cloudflare.APIError{{Code: 10013, Message: "operation pending"}},
			},
			name:          "lock rejection on 429 stays retryable",
			wantRetryable: true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			if got := tc.err.IsRetryable(); got != tc.wantRetryable {
				t.Errorf("IsRetryable() = %v, want %v", got, tc.wantRetryable)
			}
		})
	}
}
