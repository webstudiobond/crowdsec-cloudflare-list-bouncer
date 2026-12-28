package cloudflare_test

import (
	"context"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/webstudiobond/crowdsec-cloudflare-list-bouncer/internal/cloudflare"
)

func TestNewClient_DefaultTransportAndSetBaseURL(t *testing.T) {
	t.Parallel()

	client := cloudflare.NewClient("cf-auth-default", nil)
	if client == nil {
		t.Fatal("expected non-nil client")
	}

	tests := []struct {
		inputURL string
		name     string
		wantURL  string
	}{
		{
			inputURL: "https://api.example.com/v4",
			name:     "without trailing slash",
			wantURL:  "https://api.example.com/v4/accounts/account_1/rules/lists/list_1",
		},
		{
			inputURL: "https://api.example.com/v4/",
			name:     "with trailing slash",
			wantURL:  "https://api.example.com/v4/accounts/account_1/rules/lists/list_1",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			var gotURL string
			mockTransport := roundTripFunc(func(req *http.Request) (*http.Response, error) {
				gotURL = req.URL.String()
				return &http.Response{
					StatusCode: http.StatusOK,
					Body:       io.NopCloser(strings.NewReader(`{"success":true,"result":{}}`)),
					Header:     make(http.Header),
				}, nil
			})

			client := cloudflare.NewClient("cf-auth-default", &http.Client{Transport: mockTransport})
			client.SetBaseURL(tc.inputURL)

			if err := client.TestConnection(context.Background(), "account_1", "list_1"); err != nil {
				t.Fatalf("TestConnection() unexpected error: %v", err)
			}
			if gotURL != tc.wantURL {
				t.Errorf("request URL = %q, want %q", gotURL, tc.wantURL)
			}
		})
	}
}

func TestTestConnection(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name       string
		statusCode int
		wantErr    bool
		isNotFound bool
	}{
		{
			name:       "list exists and token valid",
			statusCode: http.StatusOK,
			wantErr:    false,
			isNotFound: false,
		},
		{
			name:       "list does not exist 404",
			statusCode: http.StatusNotFound,
			wantErr:    true,
			isNotFound: true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			mockTransport := roundTripFunc(func(_ *http.Request) (*http.Response, error) {
				return &http.Response{
					StatusCode: tc.statusCode,
					Body:       io.NopCloser(strings.NewReader(`{"success":true,"result":{}}`)),
					Header:     make(http.Header),
				}, nil
			})

			httpClient := &http.Client{Transport: mockTransport}
			client := cloudflare.NewClient("cf-auth-conn", httpClient)
			client.SetBaseURL("http://127.0.0.1:8080/")

			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()

			err := client.TestConnection(ctx, "acc_1", "list_1")
			if (err != nil) != tc.wantErr {
				t.Fatalf("TestConnection() error = %v, wantErr = %v", err, tc.wantErr)
			}
			if tc.isNotFound && !errors.Is(err, cloudflare.ErrListNotFound) {
				t.Errorf("expected ErrListNotFound, got %v", err)
			}
		})
	}
}

func TestTestConnection_Non404Errors(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name       string
		statusCode int
	}{
		{
			name:       "unauthorized error 401",
			statusCode: http.StatusUnauthorized,
		},
		{
			name:       "forbidden error 403",
			statusCode: http.StatusForbidden,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			mockTransport := roundTripFunc(func(_ *http.Request) (*http.Response, error) {
				return &http.Response{
					StatusCode: tc.statusCode,
					Body:       io.NopCloser(strings.NewReader(`{"success":false,"errors":[{"code":9999,"message":"auth or server failure"}]}`)),
					Header:     make(http.Header),
				}, nil
			})

			client := cloudflare.NewClient("cf-auth-conn-err", &http.Client{Transport: mockTransport})
			client.SetBaseURL("http://127.0.0.1:8080/")

			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()

			err := client.TestConnection(ctx, "acc_non404", "list_non404")
			if err == nil {
				t.Fatal("expected error, got nil")
			}
			if errors.Is(err, cloudflare.ErrListNotFound) {
				t.Errorf("did not expect ErrListNotFound for status %d", tc.statusCode)
			}
		})
	}
}

func TestRequestHeaders(t *testing.T) {
	client, transport := newScriptedClient(jsonResponse(http.StatusOK, successBody("{}")))
	accountID, listID := "acc-headers", "list-headers"

	if err := client.TestConnection(t.Context(), accountID, listID); err != nil {
		t.Fatalf("TestConnection() unexpected error: %v", err)
	}

	assertRequests(t, transport, "GET accounts/"+accountID+"/rules/lists/"+listID)
	request := transport.requests[0]
	if request.userAgent != "crowdsec-cloudflare-list-bouncer" {
		t.Errorf("User-Agent = %q, want the bouncer identity", request.userAgent)
	}
	if request.authorization != "Bearer "+testAuth {
		t.Errorf("Authorization = %q, want the bearer credential", request.authorization)
	}
}

func TestRetryOnRateLimit(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		client, transport := newScriptedClient(
			jsonResponse(http.StatusTooManyRequests, apiErrorBody(10013, "operation pending")),
			jsonResponse(http.StatusTooManyRequests, apiErrorBody(10013, "operation pending")),
			jsonResponse(http.StatusOK, successBody("{}")),
		)
		accountID, listID := "acc-rate-limit", "list-rate-limit"

		start := time.Now()
		err := client.TestConnection(t.Context(), accountID, listID)
		if err != nil {
			t.Fatalf("TestConnection() unexpected error after retrying 429: %v", err)
		}
		if got := len(transport.requests); got != 3 {
			t.Errorf("request count = %d, want 3", got)
		}

		elapsed := time.Since(start)
		if elapsed < 1125*time.Millisecond || elapsed > 1875*time.Millisecond {
			t.Errorf("elapsed = %v, want jittered backoff sleeps of 500ms then 1s", elapsed)
		}
	})
}

func TestRetryAfter_Integration(t *testing.T) {
	responseDate := time.Date(2000, time.January, 1, 0, 0, 0, 0, time.UTC).Format(http.TimeFormat)

	tests := []struct {
		name           string
		first          scriptedResponse
		wantRetryAfter time.Duration
		minElapsed     time.Duration
		maxElapsed     time.Duration
		wantCode       int
		wantCalls      int
		wantRetryable  bool
		wantErr        bool
	}{
		{
			name:          "delta-seconds is honored verbatim",
			first:         withRetryAfter(jsonResponse(http.StatusTooManyRequests, apiErrorBody(10013, "slow down")), "7"),
			minElapsed:    7 * time.Second,
			maxElapsed:    7 * time.Second,
			wantCalls:     2,
			wantRetryable: true,
		},
		{
			name:          "delta-seconds at the inline budget is honored verbatim",
			first:         withRetryAfter(jsonResponse(http.StatusTooManyRequests, apiErrorBody(10013, "slow down")), "30"),
			minElapsed:    30 * time.Second,
			maxElapsed:    30 * time.Second,
			wantCalls:     2,
			wantRetryable: true,
		},
		{
			name:           "long delta-seconds is surfaced instead of retried",
			first:          withRetryAfter(jsonResponse(http.StatusTooManyRequests, apiErrorBody(10013, "quota window")), "31"),
			wantRetryAfter: 31 * time.Second,
			wantCalls:      1,
			wantRetryable:  false,
			wantErr:        true,
		},
		{
			name:           "list quota code is never retried",
			first:          withRetryAfter(jsonResponse(http.StatusTooManyRequests, apiErrorBody(cloudflare.CodeRateLimited, "too many list modifications")), "5"),
			wantRetryAfter: 5 * time.Second,
			wantCode:       cloudflare.CodeRateLimited,
			wantCalls:      1,
			wantRetryable:  false,
			wantErr:        true,
		},
		{
			name:           "long maintenance delay on a server error is surfaced",
			first:          withRetryAfter(jsonResponse(http.StatusServiceUnavailable, apiErrorBody(10000, "maintenance")), "3600"),
			wantRetryAfter: time.Hour,
			wantCalls:      1,
			wantRetryable:  false,
			wantErr:        true,
		},
		{
			name:          "short maintenance delay on a server error is honored",
			first:         withRetryAfter(jsonResponse(http.StatusServiceUnavailable, apiErrorBody(10000, "maintenance")), "2"),
			minElapsed:    2 * time.Second,
			maxElapsed:    2 * time.Second,
			wantCalls:     2,
			wantRetryable: true,
		},
		{
			name:          "http-date is measured against the response date",
			first:         withHeader(withRetryAfter(jsonResponse(http.StatusTooManyRequests, apiErrorBody(10013, "slow down")), "Sat, 01 Jan 2000 00:00:03 GMT"), "Date", responseDate),
			minElapsed:    3 * time.Second,
			maxElapsed:    3 * time.Second,
			wantCalls:     2,
			wantRetryable: true,
		},
		{
			name:          "invalid retry-after falls back to jittered backoff",
			first:         withRetryAfter(jsonResponse(http.StatusTooManyRequests, apiErrorBody(10013, "slow down")), "soon"),
			minElapsed:    375 * time.Millisecond,
			maxElapsed:    625 * time.Millisecond,
			wantCalls:     2,
			wantRetryable: true,
		},
		{
			name:          "http-date in the past falls back to jittered backoff",
			first:         withHeader(withRetryAfter(jsonResponse(http.StatusTooManyRequests, apiErrorBody(10013, "slow down")), "Fri, 31 Dec 1999 23:59:00 GMT"), "Date", responseDate),
			minElapsed:    375 * time.Millisecond,
			maxElapsed:    625 * time.Millisecond,
			wantCalls:     2,
			wantRetryable: true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				client, transport := newScriptedClient(tc.first, jsonResponse(http.StatusOK, successBody("{}")))
				accountID, listID := "acc-retry-after", "list-retry-after"

				start := time.Now()
				err := client.TestConnection(t.Context(), accountID, listID)
				elapsed := time.Since(start)

				if (err != nil) != tc.wantErr {
					t.Fatalf("TestConnection() error = %v, wantErr = %v", err, tc.wantErr)
				}
				if got := len(transport.requests); got != tc.wantCalls {
					t.Errorf("request count = %d, want %d", got, tc.wantCalls)
				}
				if elapsed < tc.minElapsed || elapsed > tc.maxElapsed {
					t.Errorf("elapsed = %v, want within [%v, %v]", elapsed, tc.minElapsed, tc.maxElapsed)
				}
				if !tc.wantErr {
					return
				}

				var responseErr *cloudflare.ResponseError
				if !errors.As(err, &responseErr) {
					t.Fatalf("TestConnection() error = %v, want a *ResponseError in the chain", err)
				}
				if responseErr.RetryAfter() != tc.wantRetryAfter {
					t.Errorf("RetryAfter() = %v, want %v", responseErr.RetryAfter(), tc.wantRetryAfter)
				}
				if responseErr.IsRetryable() != tc.wantRetryable {
					t.Errorf("IsRetryable() = %v, want %v", responseErr.IsRetryable(), tc.wantRetryable)
				}
				if tc.wantCode != 0 && !responseErr.HasCode(tc.wantCode) {
					t.Errorf("error = %q, want code %d in the envelope", err, tc.wantCode)
				}
				if !strings.Contains(err.Error(), "(retry after "+tc.wantRetryAfter.String()+")") {
					t.Errorf("error = %q, want the requested delay in the message", err)
				}
			})
		})
	}
}

func TestDoWithRetry_EdgeCases(t *testing.T) {
	t.Parallel()

	tests := []struct {
		mockResp  func() (*http.Response, error)
		name      string
		wantCalls int
		wantErr   bool
	}{
		{
			mockResp: func() (*http.Response, error) {
				return nil, errors.New("connection reset by peer")
			},
			name:      "transport network failure",
			wantCalls: 1,
			wantErr:   true,
		},
		{
			mockResp: func() (*http.Response, error) {
				return &http.Response{
					StatusCode: http.StatusBadRequest,
					Body:       io.NopCloser(strings.NewReader("Bad Request: Plain text from reverse proxy")),
					Header:     make(http.Header),
				}, nil
			},
			name:      "non-json error body from edge gateway",
			wantCalls: 1,
			wantErr:   true,
		},
		{
			mockResp: func() (*http.Response, error) {
				return &http.Response{
					StatusCode: http.StatusOK,
					Body:       io.NopCloser(strings.NewReader("not-a-valid-json-string")),
					Header:     make(http.Header),
				}, nil
			},
			name:      "malformed json target response",
			wantCalls: 1,
			wantErr:   true,
		},
		{
			mockResp: func() (*http.Response, error) {
				return &http.Response{
					StatusCode: http.StatusOK,
					Body:       &errCloser{Reader: strings.NewReader(`{"success":true,"result":{}}`)},
					Header:     make(http.Header),
				}, nil
			},
			name:      "response body close error",
			wantCalls: 1,
			wantErr:   true,
		},
		{
			mockResp: func() (*http.Response, error) {
				return &http.Response{
					StatusCode: http.StatusOK,
					Body:       &errReader{},
					Header:     make(http.Header),
				}, nil
			},
			name:      "response body read error",
			wantCalls: 1,
			wantErr:   true,
		},
		{
			mockResp: func() (*http.Response, error) {
				return &http.Response{
					StatusCode: http.StatusOK,
					Body:       io.NopCloser(strings.NewReader(strings.Repeat("x", 16*1024*1024+1))),
					Header:     make(http.Header),
				}, nil
			},
			name:      "response body above the size limit",
			wantCalls: 1,
			wantErr:   true,
		},
		{
			mockResp: func() (*http.Response, error) {
				return &http.Response{
					StatusCode: http.StatusOK,
					Body:       io.NopCloser(strings.NewReader(`{"success":true,"result":{},"errors":[{"code":1000,"message":"rejected anyway"}],"messages":[]}`)),
					Header:     make(http.Header),
				}, nil
			},
			name:      "api errors inside a 2xx envelope fail without retry",
			wantCalls: 1,
			wantErr:   true,
		},
		{
			mockResp: func() (*http.Response, error) {
				return &http.Response{
					StatusCode: http.StatusOK,
					Body:       io.NopCloser(strings.NewReader(`{"success":false,"result":null,"errors":[],"messages":[]}`)),
					Header:     make(http.Header),
				}, nil
			},
			name:      "success flag set to false fails without retry",
			wantCalls: 1,
			wantErr:   true,
		},
		{
			mockResp: func() (*http.Response, error) {
				return &http.Response{
					StatusCode: http.StatusOK,
					Body:       io.NopCloser(strings.NewReader(`{"success":true,"result":{},"messages":[{"code":1,"message":"notice"}]}`)),
					Header:     make(http.Header),
				}, nil
			},
			name:      "messages as objects decode safely",
			wantCalls: 1,
		},
		{
			mockResp: func() (*http.Response, error) {
				return &http.Response{
					StatusCode: http.StatusOK,
					Body:       io.NopCloser(strings.NewReader(`{"success":true,"result":{},"messages":["notice"]}`)),
					Header:     make(http.Header),
				}, nil
			},
			name:      "messages as strings decode safely",
			wantCalls: 1,
		},
		{
			mockResp: func() (*http.Response, error) {
				return &http.Response{
					StatusCode: http.StatusOK,
					Body:       io.NopCloser(strings.NewReader(`{"success":true,"result":{},"messages":null}`)),
					Header:     make(http.Header),
				}, nil
			},
			name:      "messages as null decode safely",
			wantCalls: 1,
		},
		{
			mockResp: func() (*http.Response, error) {
				return &http.Response{
					StatusCode: http.StatusOK,
					Body:       io.NopCloser(strings.NewReader("")),
					Header:     make(http.Header),
				}, nil
			},
			name:      "empty 2xx body succeeds",
			wantCalls: 1,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			calls := 0
			mockTransport := roundTripFunc(func(_ *http.Request) (*http.Response, error) {
				calls++
				return tc.mockResp()
			})

			client := cloudflare.NewClient("cf-auth-edge", &http.Client{Transport: mockTransport})
			client.SetBaseURL("http://127.0.0.1:8080/")

			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()

			err := client.TestConnection(ctx, "acc_edge", "list_edge")
			if (err != nil) != tc.wantErr {
				t.Fatalf("TestConnection() error = %v, wantErr = %v", err, tc.wantErr)
			}
			if calls != tc.wantCalls {
				t.Errorf("request count = %d, want %d", calls, tc.wantCalls)
			}
		})
	}
}

func TestDoWithRetry_InvalidURL(t *testing.T) {
	t.Parallel()

	client := cloudflare.NewClient("cf-auth-invalid-url", &http.Client{})
	client.SetBaseURL("://invalid-url-schema")

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	err := client.TestConnection(ctx, "acc", "list")
	if err == nil {
		t.Fatal("expected error with invalid URL schema, got nil")
	}
}

func TestOversizedNon2xxResponsesReturnResponseError(t *testing.T) {
	t.Run("oversized 503 retries and recovers", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			oversized := strings.Repeat("e", 16*1024*1024+1)
			client, transport := newScriptedClient(
				jsonResponse(http.StatusServiceUnavailable, oversized),
				jsonResponse(http.StatusOK, successBody("{}")),
			)
			if err := client.TestConnection(t.Context(), "acc-big-503", "list-big-503"); err != nil {
				t.Fatalf("TestConnection() unexpected error: %v", err)
			}
			if got := len(transport.requests); got != 2 {
				t.Fatalf("request count = %d, want 2", got)
			}
		})
	})

	t.Run("oversized 429 preserves retry-after", func(t *testing.T) {
		oversized := strings.Repeat("q", 16*1024*1024+1)
		client, transport := newScriptedClient(
			withRetryAfter(jsonResponse(http.StatusTooManyRequests, oversized), "45"),
		)
		err := client.TestConnection(t.Context(), "acc-big-429", "list-big-429")
		var responseErr *cloudflare.ResponseError
		if !errors.As(err, &responseErr) {
			t.Fatalf("expected *ResponseError, got %v", err)
		}
		if responseErr.StatusCode != http.StatusTooManyRequests || responseErr.RetryAfter() != 45*time.Second {
			t.Fatalf("status=%d retryAfter=%v, want 429 and 45s", responseErr.StatusCode, responseErr.RetryAfter())
		}
		if got := len(transport.requests); got != 1 {
			t.Fatalf("request count = %d, want 1", got)
		}
	})

	t.Run("non-2xx with read error returns response error", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			transport := roundTripFunc(func(_ *http.Request) (*http.Response, error) {
				return &http.Response{
					StatusCode: http.StatusBadGateway,
					Body:       &errReader{},
					Header:     make(http.Header),
				}, nil
			})
			client := cloudflare.NewClient("cf-read-502", &http.Client{Transport: transport})
			client.SetBaseURL("https://api.example.com/v4/")

			err := client.TestConnection(t.Context(), "acc-read-502", "list-read-502")
			var responseErr *cloudflare.ResponseError
			if !errors.As(err, &responseErr) || responseErr.StatusCode != http.StatusBadGateway {
				t.Fatalf("expected 502 *ResponseError, got %v", err)
			}
		})
	})
}

func TestTestConnection_InvalidIdentifiers(t *testing.T) {
	tests := []struct {
		name    string
		account string
		list    string
	}{
		{name: "bad account id", account: "../acc", list: "list-ok"},
		{name: "bad list id", account: "acc-ok", list: "list/bad"},
		{name: "empty account id", account: "", list: "list-empty-acc"},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			client, transport := newScriptedClient()
			err := client.TestConnection(t.Context(), tc.account, tc.list)
			if err == nil || !strings.Contains(err.Error(), "invalid cloudflare") {
				t.Fatalf("TestConnection() error = %v, want invalid identifier error", err)
			}
			if got := len(transport.requests); got != 0 {
				t.Fatalf("request count = %d, want 0", got)
			}
		})
	}
}
