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
	"time"

	"github.com/webstudiobond/crowdsec-cloudflare-list-bouncer/internal/crowdsec"
)

func TestStreamDecisions(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name         string
		responseJSON string
		statusCode   int
		wantNewCount int
		wantDelCount int
		startup      bool
		wantErr      bool
	}{
		{
			name: "initial sync startup with active bans and unknown fields",
			responseJSON: `{
				"new": [
					{
						"origin": "crowdsec",
						"type": "ban",
						"scope": "Ip",
						"value": "192.0.2.1",
						"scenario": "ssh-bf",
						"duration": "4h0m0s",
						"id": 101,
						"uuid": "ignored-field",
						"simulated": false
					}
				],
				"deleted": [],
				"extra_meta": {"ignored": [1, 2, 3]}
			}`,
			statusCode:   http.StatusOK,
			wantNewCount: 1,
			wantDelCount: 0,
			startup:      true,
		},
		{
			name: "incremental stream with additions and deletions",
			responseJSON: `{
				"new": [
					{"origin":"cscli","type":"ban","scope":"Range","value":"198.51.100.0/24","scenario":"manual-ban","duration":"24h0m0s","id":102}
				],
				"deleted": [
					{"origin":"crowdsec","type":"ban","scope":"Ip","value":"192.0.2.2","scenario":"ssh-bf","duration":"0s","id":101}
				]
			}`,
			statusCode:   http.StatusOK,
			wantNewCount: 1,
			wantDelCount: 1,
			startup:      false,
		},
		{
			name:         "null root object",
			responseJSON: `null`,
			statusCode:   http.StatusOK,
		},
		{
			name:         "null arrays",
			responseJSON: `{"new":null,"deleted":null}`,
			statusCode:   http.StatusOK,
		},
		{
			name:         "empty 200 body fails",
			responseJSON: ``,
			statusCode:   http.StatusOK,
			wantErr:      true,
		},
		{
			name:         "malformed json payload error",
			responseJSON: `{"invalid_json": true`,
			statusCode:   http.StatusOK,
			wantErr:      true,
		},
		{
			name:         "non-object root fails",
			responseJSON: `[]`,
			statusCode:   http.StatusOK,
			wantErr:      true,
		},
		{
			name:         "wrong type for new field fails",
			responseJSON: `{"new":"unexpected"}`,
			statusCode:   http.StatusOK,
			wantErr:      true,
		},
		{
			name:         "duplicate json keys rejected",
			responseJSON: `{"new":[{"id":1,"id":2,"value":"192.0.2.3"}]}`,
			statusCode:   http.StatusOK,
			wantErr:      true,
		},
		{
			name:         "trailing garbage after object fails",
			responseJSON: `{"new":[],"deleted":[]} {}`,
			statusCode:   http.StatusOK,
			wantErr:      true,
		},
		{
			name:         "invalid trailing syntax after object fails",
			responseJSON: `{"new":[],"deleted":[]} @@@`,
			statusCode:   http.StatusOK,
			wantErr:      true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			transport := roundTripFunc(func(r *http.Request) (*http.Response, error) {
				if r.Header.Get("X-Api-Key") != "dummy-lapi-auth-key" {
					return jsonResponse(http.StatusUnauthorized, `{"message":"unauthorized"}`), nil
				}
				if r.Header.Get("User-Agent") != "crowdsec-cloudflare-list-bouncer/test-version" {
					return jsonResponse(http.StatusBadRequest, `{"message":"bad user agent"}`), nil
				}
				return jsonResponse(tc.statusCode, tc.responseJSON), nil
			})

			client := newTestClient(transport, nil, 0)
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()

			res, err := client.StreamDecisions(ctx, tc.startup)
			if (err != nil) != tc.wantErr {
				t.Fatalf("StreamDecisions() error = %v, wantErr = %v", err, tc.wantErr)
			}
			if tc.wantErr {
				return
			}
			if len(res.New) != tc.wantNewCount {
				t.Errorf("New count = %d, want %d", len(res.New), tc.wantNewCount)
			}
			if len(res.Deleted) != tc.wantDelCount {
				t.Errorf("Deleted count = %d, want %d", len(res.Deleted), tc.wantDelCount)
			}
		})
	}
}

func TestStreamDecisionsFunc(t *testing.T) {
	t.Parallel()

	t.Run("nil callbacks skip arrays and count items", func(t *testing.T) {
		t.Parallel()
		body := `{"new":[{"id":1,"value":"192.0.2.10"},{"id":2,"value":"192.0.2.11"}],"deleted":[{"id":3,"value":"192.0.2.12"}]}`
		transport := roundTripFunc(func(_ *http.Request) (*http.Response, error) {
			return jsonResponse(http.StatusOK, body), nil
		})

		stats, err := newTestClient(transport, nil, 0).StreamDecisionsFunc(context.Background(), true, nil, nil)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if stats.NewCount != 2 || stats.DeletedCount != 1 {
			t.Fatalf("stats = %+v, want {NewCount:2 DeletedCount:1}", stats)
		}
	})

	t.Run("nil callback propagates malformed item error", func(t *testing.T) {
		t.Parallel()
		transport := roundTripFunc(func(_ *http.Request) (*http.Response, error) {
			return jsonResponse(http.StatusOK, `{"new":[{]}`), nil
		})

		if _, err := newTestClient(transport, nil, 0).StreamDecisionsFunc(context.Background(), false, nil, nil); err == nil {
			t.Fatal("expected malformed item error, got nil")
		}
	})

	t.Run("zeroes decision fields between consecutive items", func(t *testing.T) {
		t.Parallel()
		body := `{"new":[{"id":1,"origin":"crowdsec","scenario":"ssh-bf","duration":"4h","value":"192.0.2.20"},{"id":2,"value":"192.0.2.21"}]}`
		transport := roundTripFunc(func(_ *http.Request) (*http.Response, error) {
			return jsonResponse(http.StatusOK, body), nil
		})

		var got []crowdsec.Decision
		_, err := newTestClient(transport, nil, 0).StreamDecisionsFunc(context.Background(), false, func(d crowdsec.Decision) error {
			got = append(got, d)
			return nil
		}, nil)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if len(got) != 2 {
			t.Fatalf("len = %d, want 2", len(got))
		}
		if got[1].Scenario != "" || got[1].Duration != "" || got[1].Origin != "" {
			t.Fatalf("stale fields leaked into second decision: %+v", got[1])
		}
	})

	t.Run("retryable callback error aborts stream without retry", func(t *testing.T) {
		t.Parallel()
		var attempts atomic.Int32
		cbErr := &retryableCallbackError{msg: "stop streaming"}
		body := `{"new":[{"id":1,"value":"192.0.2.30"},{"id":2,"value":"192.0.2.31"}]}`
		transport := roundTripFunc(func(_ *http.Request) (*http.Response, error) {
			attempts.Add(1)
			return jsonResponse(http.StatusOK, body), nil
		})

		stats, err := newTestClient(transport, nil, 0).StreamDecisionsFunc(context.Background(), false, func(_ crowdsec.Decision) error {
			return cbErr
		}, nil)
		if !errors.Is(err, cbErr) {
			t.Fatalf("error = %v, want %v", err, cbErr)
		}
		if attempts.Load() != 1 {
			t.Fatalf("attempts = %d, want 1", attempts.Load())
		}
		if stats.NewCount != 1 {
			t.Fatalf("NewCount = %d, want 1", stats.NewCount)
		}
	})

	t.Run("context canceled mid-stream stops iteration", func(t *testing.T) {
		t.Parallel()
		ctx, cancel := context.WithCancel(context.Background())
		body := `{"new":[{"id":1,"value":"192.0.2.32"},{"id":2,"value":"192.0.2.33"}]}`
		transport := roundTripFunc(func(_ *http.Request) (*http.Response, error) {
			return jsonResponse(http.StatusOK, body), nil
		})

		_, err := newTestClient(transport, nil, 0).StreamDecisionsFunc(ctx, false, func(_ crowdsec.Decision) error {
			cancel()
			return nil
		}, nil)
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("error = %v, want context.Canceled", err)
		}
	})
}

func TestStreamDecisions_BodyLimit(t *testing.T) {
	t.Parallel()

	payload := `{"new":[],"deleted":[]}`

	t.Run("exact limit succeeds", func(t *testing.T) {
		t.Parallel()
		transport := roundTripFunc(func(_ *http.Request) (*http.Response, error) {
			return jsonResponse(http.StatusOK, payload), nil
		})
		if _, err := newTestClient(transport, nil, int64(len(payload))).StreamDecisions(context.Background(), false); err != nil {
			t.Fatalf("unexpected error at exact limit: %v", err)
		}
	})

	t.Run("limit plus one mid-json reports size error", func(t *testing.T) {
		t.Parallel()
		oversized := `{"new":[{"id":1,"value":"192.0.2.41","scenario":"` + strings.Repeat("a", 2048) + `"}]}`
		transport := roundTripFunc(func(_ *http.Request) (*http.Response, error) {
			return jsonResponse(http.StatusOK, oversized), nil
		})
		_, err := newTestClient(transport, nil, 1024).StreamDecisions(context.Background(), false)
		if err == nil || !strings.Contains(err.Error(), "response body exceeds 1024 bytes") {
			t.Fatalf("error = %v, want explicit body limit error", err)
		}
	})

	t.Run("limit plus one trailing newline reports size error", func(t *testing.T) {
		t.Parallel()
		transport := roundTripFunc(func(_ *http.Request) (*http.Response, error) {
			return jsonResponse(http.StatusOK, payload+"\n"), nil
		})
		_, err := newTestClient(transport, nil, int64(len(payload))).StreamDecisions(context.Background(), false)
		if err == nil || !strings.Contains(err.Error(), "response body exceeds") {
			t.Fatalf("error = %v, want explicit body limit error", err)
		}
	})

	t.Run("callback error is not masked when limit reached", func(t *testing.T) {
		t.Parallel()
		body := `{"new":[{"id":1,"value":"192.0.2.40"}]}`
		cbErr := errors.New("callback aborted")
		transport := roundTripFunc(func(_ *http.Request) (*http.Response, error) {
			return jsonResponse(http.StatusOK, body+"\n"), nil
		})
		_, err := newTestClient(transport, nil, int64(len(body))).StreamDecisionsFunc(context.Background(), false, func(_ crowdsec.Decision) error {
			return cbErr
		}, nil)
		if !errors.Is(err, cbErr) {
			t.Fatalf("error = %v, want %v", err, cbErr)
		}
	})
}

func TestStreamDecisionsRetry(t *testing.T) {
	t.Run("retries transient 503", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			var attempts atomic.Int32
			transport := roundTripFunc(func(_ *http.Request) (*http.Response, error) {
				if attempts.Add(1) < 3 {
					return jsonResponse(http.StatusServiceUnavailable, `{"error":"lapi booting"}`), nil
				}
				return jsonResponse(http.StatusOK, `{"new":[],"deleted":[]}`), nil
			})

			res, err := newTestClient(transport, nil, 0).StreamDecisions(context.Background(), false)
			if err != nil {
				t.Fatalf("expected stream to succeed after retries, got %v", err)
			}
			if len(res.New) != 0 || len(res.Deleted) != 0 {
				t.Errorf("expected empty lists, got %+v", res)
			}
			if attempts.Load() != 3 {
				t.Errorf("attempts = %d, want 3", attempts.Load())
			}
		})
	})

	t.Run("honors Retry-After without jitter", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			var attempts atomic.Int32
			transport := roundTripFunc(func(_ *http.Request) (*http.Response, error) {
				if attempts.Add(1) == 1 {
					resp := jsonResponse(http.StatusTooManyRequests, "slow down")
					resp.Header.Set("Retry-After", "3")
					return resp, nil
				}
				return jsonResponse(http.StatusOK, `{"new":[],"deleted":[]}`), nil
			})

			start := time.Now()
			if _, err := newTestClient(transport, nil, 0).StreamDecisions(context.Background(), false); err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if elapsed := time.Since(start); elapsed != 3*time.Second {
				t.Fatalf("elapsed = %v, want exactly 3s", elapsed)
			}
			if attempts.Load() != 2 {
				t.Fatalf("attempts = %d, want 2", attempts.Load())
			}
		})
	})

	t.Run("does not retry Retry-After above maxRetryDelay", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			var attempts atomic.Int32
			transport := roundTripFunc(func(_ *http.Request) (*http.Response, error) {
				attempts.Add(1)
				resp := jsonResponse(http.StatusTooManyRequests, "rate limited")
				resp.Header.Set("Retry-After", "11")
				return resp, nil
			})

			start := time.Now()
			_, err := newTestClient(transport, nil, 0).StreamDecisions(context.Background(), false)
			if err == nil {
				t.Fatal("expected error, got nil")
			}
			if elapsed := time.Since(start); elapsed != 0 {
				t.Fatalf("elapsed = %v, want 0", elapsed)
			}
			if attempts.Load() != 1 {
				t.Fatalf("attempts = %d, want 1", attempts.Load())
			}
		})
	})
}

func TestStreamDecisions_QueryParams(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name        string
		wantOrigins string
		wantStartup string
		origins     []string
		startup     bool
	}{
		{origins: []string{"cscli", "engine"}, name: "with origins and startup true", wantOrigins: "cscli,engine", wantStartup: "true", startup: true},
		{origins: []string{"daemon"}, name: "with origins and startup false", wantOrigins: "daemon", wantStartup: "", startup: false},
		{origins: nil, name: "nil origins and startup true", wantOrigins: "", wantStartup: "true", startup: true},
		{origins: nil, name: "nil origins and startup false", wantOrigins: "", wantStartup: "", startup: false},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			var capturedURL string
			transport := roundTripFunc(func(r *http.Request) (*http.Response, error) {
				capturedURL = r.URL.String()
				return jsonResponse(http.StatusOK, `{"new":[],"deleted":[]}`), nil
			})

			if _, err := newTestClient(transport, tc.origins, 0).StreamDecisions(context.Background(), tc.startup); err != nil {
				t.Fatalf("StreamDecisions() unexpected error: %v", err)
			}

			parsedURL, err := url.Parse(capturedURL)
			if err != nil {
				t.Fatalf("failed to parse captured URL: %v", err)
			}
			query := parsedURL.Query()

			if got := query.Get("origins"); got != tc.wantOrigins {
				t.Errorf("origins = %q, want %q", got, tc.wantOrigins)
			}
			if got := query.Get("startup"); got != tc.wantStartup {
				t.Errorf("startup = %q, want %q", got, tc.wantStartup)
			}
		})
	}
}

func TestStreamDecisions_EdgeCases(t *testing.T) {
	t.Parallel()

	tests := []struct {
		transport roundTripFunc
		name      string
	}{
		{
			name: "transport network failure",
			transport: func(_ *http.Request) (*http.Response, error) {
				return nil, errors.New("simulated network drop")
			},
		},
		{
			name: "body read error",
			transport: func(_ *http.Request) (*http.Response, error) {
				return &http.Response{
					StatusCode: http.StatusOK,
					Body:       &errReader{},
					Header:     make(http.Header),
				}, nil
			},
		},
		{
			name: "body close error",
			transport: func(_ *http.Request) (*http.Response, error) {
				return &http.Response{
					StatusCode: http.StatusOK,
					Body:       &errCloser{Reader: strings.NewReader(`{"new":[],"deleted":[]}`)},
					Header:     make(http.Header),
				}, nil
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if _, err := newTestClient(tc.transport, nil, 0).StreamDecisions(context.Background(), false); err == nil {
				t.Fatalf("expected error for %s, got nil", tc.name)
			}
		})
	}
}

func TestStreamDecisions_BadURL(t *testing.T) {
	t.Parallel()

	client := crowdsec.NewClient("https://stream-bad.example.com/\x7f", "bad-stream-url-key", "0.0.1", nil, 0, nil)
	if _, err := client.StreamDecisions(context.Background(), false); err == nil {
		t.Fatal("expected url parse error, got nil")
	}
}
