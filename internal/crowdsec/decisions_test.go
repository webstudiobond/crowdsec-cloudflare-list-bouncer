package crowdsec_test

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"

	"github.com/webstudiobond/crowdsec-cloudflare-list-bouncer/internal/crowdsec"
)

func TestListDecisions(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name      string
		body      string
		wantCount int
		wantErr   bool
	}{
		{
			name: "decodes array with unknown fields",
			body: `[
				{"id":1,"origin":"cscli","type":"ban","scope":"Ip","value":"203.0.113.1","scenario":"manual","duration":"12h","simulated":false},
				{"id":2,"origin":"crowdsec","type":"ban","scope":"Range","value":"2001:db8::/64","scenario":"scan","duration":"4h"}
			]`,
			wantCount: 2,
		},
		{
			name:      "null response yields empty slice",
			body:      `null`,
			wantCount: 0,
		},
		{
			name:    "empty 200 body fails",
			body:    ``,
			wantErr: true,
		},
		{
			name:    "non-array root fails",
			body:    `{"new":[]}`,
			wantErr: true,
		},
		{
			name:    "malformed json fails",
			body:    `[{"id":1`,
			wantErr: true,
		},
		{
			name:    "trailing garbage fails",
			body:    `[] []`,
			wantErr: true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			transport := roundTripFunc(func(_ *http.Request) (*http.Response, error) {
				return jsonResponse(http.StatusOK, tc.body), nil
			})

			decisions, err := newTestClient(transport, nil, 0).ListDecisions(context.Background(), nil)
			if (err != nil) != tc.wantErr {
				t.Fatalf("ListDecisions() error = %v, wantErr = %v", err, tc.wantErr)
			}
			if tc.wantErr {
				return
			}
			if len(decisions) != tc.wantCount {
				t.Fatalf("len(decisions) = %d, want %d", len(decisions), tc.wantCount)
			}
		})
	}
}

func TestListDecisionsFunc(t *testing.T) {
	t.Parallel()

	t.Run("nil callback skips values and counts items", func(t *testing.T) {
		t.Parallel()
		body := `[{"id":1,"value":"203.0.113.10"},{"id":2,"value":"203.0.113.11"}]`
		transport := roundTripFunc(func(_ *http.Request) (*http.Response, error) {
			return jsonResponse(http.StatusOK, body), nil
		})

		count, err := newTestClient(transport, nil, 0).ListDecisionsFunc(context.Background(), nil, nil)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if count != 2 {
			t.Fatalf("count = %d, want 2", count)
		}
	})

	t.Run("callback error aborts without retry", func(t *testing.T) {
		t.Parallel()
		var attempts atomic.Int32
		cbErr := &retryableCallbackError{msg: "halt list"}
		body := `[{"id":1,"value":"203.0.113.12"},{"id":2,"value":"203.0.113.13"}]`
		transport := roundTripFunc(func(_ *http.Request) (*http.Response, error) {
			attempts.Add(1)
			return jsonResponse(http.StatusOK, body), nil
		})

		count, err := newTestClient(transport, nil, 0).ListDecisionsFunc(context.Background(), nil, func(_ crowdsec.Decision) error {
			return cbErr
		})
		if !errors.Is(err, cbErr) {
			t.Fatalf("error = %v, want %v", err, cbErr)
		}
		if attempts.Load() != 1 || count != 1 {
			t.Fatalf("attempts=%d count=%d, want 1 and 1", attempts.Load(), count)
		}
	})
}

func TestListDecisions_OriginsParam(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		want    string
		origins []string
	}{
		{name: "nil origins omitted", origins: nil, want: ""},
		{name: "empty origins omitted", origins: []string{"  ", ""}, want: ""},
		{name: "trimmed and deduplicated", origins: []string{"cscli, crowdsec", " cscli ", "CAPI"}, want: "cscli,crowdsec,CAPI"},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			var capturedURL string
			transport := roundTripFunc(func(r *http.Request) (*http.Response, error) {
				capturedURL = r.URL.String()
				return jsonResponse(http.StatusOK, `[]`), nil
			})

			if _, err := newTestClient(transport, nil, 0).ListDecisions(context.Background(), tc.origins); err != nil {
				t.Fatalf("unexpected error: %v", err)
			}

			parsedURL, err := url.Parse(capturedURL)
			if err != nil {
				t.Fatalf("failed to parse URL: %v", err)
			}
			if got := parsedURL.Query().Get("origins"); got != tc.want {
				t.Fatalf("origins = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestListDecisions_BodyLimitAndEdgeCases(t *testing.T) {
	t.Parallel()

	payload := `[{"id":1,"value":"203.0.113.20"}]`

	t.Run("exact limit succeeds", func(t *testing.T) {
		t.Parallel()
		transport := roundTripFunc(func(_ *http.Request) (*http.Response, error) {
			return jsonResponse(http.StatusOK, payload), nil
		})
		if _, err := newTestClient(transport, nil, int64(len(payload))).ListDecisions(context.Background(), nil); err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
	})

	t.Run("exceeding limit reports size error", func(t *testing.T) {
		t.Parallel()
		transport := roundTripFunc(func(_ *http.Request) (*http.Response, error) {
			return jsonResponse(http.StatusOK, payload+"\n"), nil
		})
		_, err := newTestClient(transport, nil, int64(len(payload))).ListDecisions(context.Background(), nil)
		if err == nil || !strings.Contains(err.Error(), "response body exceeds") {
			t.Fatalf("error = %v, want explicit body limit error", err)
		}
	})

	t.Run("bad base url", func(t *testing.T) {
		t.Parallel()
		client := crowdsec.NewClient("https://decisions-bad.example.com/\x7f", "bad-list-key", "0.0.1", nil, 0, nil)
		if _, err := client.ListDecisions(context.Background(), nil); err == nil {
			t.Fatal("expected url parse error, got nil")
		}
	})

	t.Run("network error", func(t *testing.T) {
		t.Parallel()
		transport := roundTripFunc(func(_ *http.Request) (*http.Response, error) {
			return nil, errors.New("simulated network error")
		})
		if _, err := newTestClient(transport, nil, 0).ListDecisions(context.Background(), nil); err == nil {
			t.Fatal("expected network error, got nil")
		}
	})

	t.Run("close error", func(t *testing.T) {
		t.Parallel()
		transport := roundTripFunc(func(_ *http.Request) (*http.Response, error) {
			return &http.Response{
				StatusCode: http.StatusOK,
				Body:       &errCloser{Reader: strings.NewReader(`[]`)},
				Header:     make(http.Header),
			}, nil
		})
		if _, err := newTestClient(transport, nil, 0).ListDecisions(context.Background(), nil); err == nil {
			t.Fatal("expected close error, got nil")
		}
	})
}

func TestListDecisionsRetry(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var attempts atomic.Int32
		transport := roundTripFunc(func(_ *http.Request) (*http.Response, error) {
			if attempts.Add(1) < 2 {
				return jsonResponse(http.StatusServiceUnavailable, "restarting"), nil
			}
			return jsonResponse(http.StatusOK, `[{"id":7,"value":"203.0.113.30"}]`), nil
		})

		decisions, err := newTestClient(transport, nil, 0).ListDecisions(context.Background(), nil)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if len(decisions) != 1 || decisions[0].ID != 7 {
			t.Fatalf("decisions = %+v, want single decision ID 7", decisions)
		}
		if attempts.Load() != 2 {
			t.Fatalf("attempts = %d, want 2", attempts.Load())
		}
	})
}
