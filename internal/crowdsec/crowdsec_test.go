package crowdsec_test

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/webstudiobond/crowdsec-cloudflare-list-bouncer/internal/crowdsec"
	"github.com/webstudiobond/crowdsec-cloudflare-list-bouncer/internal/httputil"
)

func TestNewClient_DefaultTransportAndEmptyVersion(t *testing.T) {
	t.Parallel()

	client := crowdsec.NewClient("https://default.lapi.example.com", "default-cs-key", "", nil, 0, nil)
	if client == nil {
		t.Fatal("expected non-nil client")
	}

	clientTrailing := crowdsec.NewClient("https://trailing.lapi.example.com/", "default-cs-key-alt", "1.0.0", nil, 0, nil)
	if clientTrailing == nil {
		t.Fatal("expected non-nil clientTrailing")
	}
}

func TestNewClient_OriginsClonedAndNormalized(t *testing.T) {
	t.Parallel()

	origins := []string{"sensor, scanner", "  sensor ", "", "blocker"}
	var capturedURL string
	transport := roundTripFunc(func(r *http.Request) (*http.Response, error) {
		capturedURL = r.URL.String()
		return jsonResponse(http.StatusOK, `{"new":[],"deleted":[]}`), nil
	})

	client := newTestClient(transport, origins, 0)
	origins[0] = "mutated_origin"

	if _, err := client.StreamDecisions(context.Background(), false); err != nil {
		t.Fatalf("unexpected StreamDecisions error: %v", err)
	}

	parsedURL, err := url.Parse(capturedURL)
	if err != nil {
		t.Fatalf("failed to parse captured URL: %v", err)
	}
	if got := parsedURL.Query().Get("origins"); got != "sensor,scanner,blocker" {
		t.Errorf("origins = %q, want %q", got, "sensor,scanner,blocker")
	}
}

func TestAPIError_ErrorAndRetryable(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name           string
		retryAfter     string
		body           string
		wantSubstr     string
		statusCode     int
		wantRetryAfter time.Duration
		wantRetryable  bool
	}{
		{
			name:          "forbidden is not retryable",
			statusCode:    http.StatusForbidden,
			body:          "invalid credentials",
			wantSubstr:    "crowdsec lapi returned status 403: invalid credentials",
			wantRetryable: false,
		},
		{
			name:           "rate limit with short retry-after is retryable",
			statusCode:     http.StatusTooManyRequests,
			retryAfter:     "10",
			body:           "slow down",
			wantSubstr:     "(retry after 10s)",
			wantRetryAfter: 10 * time.Second,
			wantRetryable:  true,
		},
		{
			name:           "rate limit with long retry-after is not retryable",
			statusCode:     http.StatusTooManyRequests,
			retryAfter:     "11",
			body:           "cooldown required",
			wantSubstr:     "(retry after 11s)",
			wantRetryAfter: 11 * time.Second,
			wantRetryable:  false,
		},
		{
			name:          "server error without retry-after is retryable",
			statusCode:    http.StatusServiceUnavailable,
			body:          "booting",
			wantSubstr:    "crowdsec lapi returned status 503: booting",
			wantRetryable: true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			transport := roundTripFunc(func(_ *http.Request) (*http.Response, error) {
				resp := jsonResponse(tc.statusCode, tc.body)
				if tc.retryAfter != "" {
					resp.Header.Set("Retry-After", tc.retryAfter)
				}
				return resp, nil
			})

			client := newTestClient(transport, nil, 0)
			err := client.TestConnection(context.Background())
			if err == nil {
				t.Fatal("expected error, got nil")
			}

			var apiErr *crowdsec.APIError
			if !errors.As(err, &apiErr) {
				t.Fatalf("expected *crowdsec.APIError, got %v", err)
			}
			if !strings.Contains(apiErr.Error(), tc.wantSubstr) {
				t.Errorf("Error() = %q, want substring %q", apiErr.Error(), tc.wantSubstr)
			}
			if apiErr.IsRetryable() != tc.wantRetryable {
				t.Errorf("IsRetryable() = %v, want %v", apiErr.IsRetryable(), tc.wantRetryable)
			}
			if apiErr.RetryAfter() != tc.wantRetryAfter {
				t.Errorf("RetryAfter() = %v, want %v", apiErr.RetryAfter(), tc.wantRetryAfter)
			}
		})
	}
}

func TestConnection(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name       string
		statusCode int
		wantErr    bool
	}{
		{name: "successful ping", statusCode: http.StatusOK, wantErr: false},
		{name: "forbidden invalid key", statusCode: http.StatusForbidden, wantErr: true},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			transport := roundTripFunc(func(r *http.Request) (*http.Response, error) {
				if r.Method != http.MethodGet || r.URL.Path != "/v1/decisions" {
					t.Errorf("request = %s %s, want GET /v1/decisions", r.Method, r.URL.Path)
				}
				if got := r.URL.Query().Get("ip"); got != "192.0.2.1" {
					t.Errorf("ip query = %q, want 192.0.2.1", got)
				}
				if r.URL.Query().Has("startup") {
					t.Errorf("unexpected startup query parameter: %q", r.URL.RawQuery)
				}
				if r.Header.Get("Accept") != "application/json" {
					t.Errorf("Accept = %q, want application/json", r.Header.Get("Accept"))
				}
				return jsonResponse(tc.statusCode, ""), nil
			})

			client := newTestClient(transport, nil, 0)
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()

			err := client.TestConnection(ctx)
			if (err != nil) != tc.wantErr {
				t.Fatalf("TestConnection() error = %v, wantErr = %v", err, tc.wantErr)
			}
		})
	}
}

func TestTestConnection_EdgeCases(t *testing.T) {
	t.Parallel()

	t.Run("bad base url", func(t *testing.T) {
		t.Parallel()
		client := crowdsec.NewClient("https://bad.lapi.example.com/\x7f", "bad-url-key", "0.0.1", nil, 0, nil)
		if err := client.TestConnection(context.Background()); err == nil {
			t.Fatal("expected url parse error, got nil")
		}
	})

	t.Run("dial failure", func(t *testing.T) {
		t.Parallel()
		transport := roundTripFunc(func(_ *http.Request) (*http.Response, error) {
			return nil, errors.New("simulated dial failure")
		})
		if err := newTestClient(transport, nil, 0).TestConnection(context.Background()); err == nil {
			t.Fatal("expected dial failure error, got nil")
		}
	})

	t.Run("close error", func(t *testing.T) {
		t.Parallel()
		transport := roundTripFunc(func(_ *http.Request) (*http.Response, error) {
			return &http.Response{
				StatusCode: http.StatusOK,
				Body:       &errCloser{Reader: strings.NewReader("")},
				Header:     make(http.Header),
			}, nil
		})
		if err := newTestClient(transport, nil, 0).TestConnection(context.Background()); err == nil {
			t.Fatal("expected body close error, got nil")
		}
	})

	t.Run("non-200 body read failure", func(t *testing.T) {
		t.Parallel()
		transport := roundTripFunc(func(_ *http.Request) (*http.Response, error) {
			return &http.Response{
				StatusCode: http.StatusBadGateway,
				Body:       &errReader{},
				Header:     make(http.Header),
			}, nil
		})
		err := newTestClient(transport, nil, 0).TestConnection(context.Background())
		var apiErr *crowdsec.APIError
		if !errors.As(err, &apiErr) || apiErr.Message != "" {
			t.Fatalf("expected empty message on read error, got %v", apiErr)
		}
	})

	t.Run("non-200 body truncated utf8-safe", func(t *testing.T) {
		t.Parallel()
		oversized := strings.Repeat("€", httputil.MaxErrorBodyBytes)
		transport := roundTripFunc(func(_ *http.Request) (*http.Response, error) {
			return jsonResponse(http.StatusBadRequest, oversized), nil
		})
		err := newTestClient(transport, nil, 0).TestConnection(context.Background())
		var apiErr *crowdsec.APIError
		if !errors.As(err, &apiErr) {
			t.Fatalf("expected *crowdsec.APIError, got %v", err)
		}
		if len(apiErr.Message) > httputil.MaxErrorBodyBytes || !utf8.ValidString(apiErr.Message) {
			t.Fatalf("message len=%d valid=%v, want <= %d valid UTF-8",
				len(apiErr.Message), utf8.ValidString(apiErr.Message), httputil.MaxErrorBodyBytes)
		}
	})

	t.Run("no retry on 503", func(t *testing.T) {
		t.Parallel()
		var attempts atomic.Int32
		transport := roundTripFunc(func(_ *http.Request) (*http.Response, error) {
			attempts.Add(1)
			return jsonResponse(http.StatusServiceUnavailable, "starting"), nil
		})
		if err := newTestClient(transport, nil, 0).TestConnection(context.Background()); err == nil {
			t.Fatal("expected 503 error, got nil")
		}
		if attempts.Load() != 1 {
			t.Fatalf("attempts = %d, want 1", attempts.Load())
		}
	})

	t.Run("drains body on 200 for keep-alive", func(t *testing.T) {
		t.Parallel()
		body := strings.NewReader("null")
		transport := roundTripFunc(func(_ *http.Request) (*http.Response, error) {
			return &http.Response{
				StatusCode: http.StatusOK,
				Body:       io.NopCloser(body),
				Header:     make(http.Header),
			}, nil
		})
		if err := newTestClient(transport, nil, 0).TestConnection(context.Background()); err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if body.Len() != 0 {
			t.Fatalf("remaining unread bytes = %d, want 0", body.Len())
		}
	})
}
