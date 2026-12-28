package crowdsec

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"
)

func mockNewRequestFail(_ context.Context, _, _ string, _ io.Reader) (*http.Request, error) {
	return nil, errors.New("simulated request creation failure")
}

func TestDefaultNewRequestWithContext(t *testing.T) {
	req, err := defaultNewRequestWithContext(context.Background(), http.MethodGet, "https://lapi.example.com/test", http.NoBody)
	if err != nil {
		t.Fatalf("defaultNewRequestWithContext() unexpected error: %v", err)
	}
	if req.Method != http.MethodGet {
		t.Fatalf("req.Method = %q, want GET", req.Method)
	}

	_, err = defaultNewRequestWithContext(context.Background(), http.MethodGet, "https://lapi.example.com/\x7f", http.NoBody)
	if err == nil {
		t.Fatal("expected error for control char URL, got nil")
	}
}

func TestNewRequestError(t *testing.T) {
	prev := newRequestWithContext
	newRequestWithContext = mockNewRequestFail
	t.Cleanup(func() {
		newRequestWithContext = prev
	})

	client := NewClient("https://lapi.example.com", "test-lapi-key", "0.0.1", nil, 0, nil)

	tests := []struct {
		call func() error
		name string
	}{
		{
			name: "StreamDecisions",
			call: func() error {
				_, err := client.StreamDecisions(context.Background(), false)
				return err
			},
		},
		{
			name: "ListDecisions",
			call: func() error {
				_, err := client.ListDecisions(context.Background(), nil)
				return err
			},
		},
		{
			name: "TestConnection",
			call: func() error {
				return client.TestConnection(context.Background())
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			err := tc.call()
			if err == nil || !strings.Contains(err.Error(), "create crowdsec request") {
				t.Fatalf("expected create crowdsec request error, got %v", err)
			}
		})
	}
}

func TestFormatOriginsParam(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		want    string
		origins []string
	}{
		{name: "nil slice", origins: nil, want: ""},
		{name: "empty slice", origins: []string{}, want: ""},
		{name: "whitespace only", origins: []string{" ", "\t"}, want: ""},
		{name: "splits trims and deduplicates preserving order", origins: []string{"crowdsec, cscli", " CAPI ", "cscli", "", "crowdsec,lists"}, want: "crowdsec,cscli,CAPI,lists"},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if got := formatOriginsParam(tc.origins); got != tc.want {
				t.Fatalf("formatOriginsParam(%v) = %q, want %q", tc.origins, got, tc.want)
			}
		})
	}
}

func TestBuildEndpoint(t *testing.T) {
	t.Parallel()

	tests := []struct {
		query   url.Values
		name    string
		baseURL string
		path    string
		want    string
		wantErr bool
	}{
		{
			name:    "joins sub-path without trailing slash",
			baseURL: "https://lapi.example.com/sub",
			path:    streamEndpointPath,
			query:   url.Values{"startup": {"true"}},
			want:    "https://lapi.example.com/sub/v1/decisions/stream?startup=true",
		},
		{
			name:    "normalizes trailing slashes preserves percent encoding and strips query and fragment",
			baseURL: "https://lapi.example.com/my%20lapi///?old=1#frag",
			path:    decisionsEndpointPath,
			query:   url.Values{"origins": {"crowdsec"}},
			want:    "https://lapi.example.com/my%20lapi/v1/decisions?origins=crowdsec",
		},
		{
			name:    "rejects invalid base url",
			baseURL: "https://lapi.example.com/\x7f",
			path:    decisionsEndpointPath,
			wantErr: true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			client := NewClient(tc.baseURL, "endpoint-key", "0.0.1", nil, 0, nil)
			got, err := client.buildEndpoint(tc.path, tc.query)
			if (err != nil) != tc.wantErr {
				t.Fatalf("buildEndpoint() error = %v, wantErr = %v", err, tc.wantErr)
			}
			if !tc.wantErr && got != tc.want {
				t.Fatalf("endpoint = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestNonRetryableError(t *testing.T) {
	t.Parallel()

	baseErr := errors.New("root failure")

	nonRetry := &nonRetryableError{err: baseErr}
	if nonRetry.Error() != baseErr.Error() {
		t.Errorf("nonRetryableError.Error() = %q, want %q", nonRetry.Error(), baseErr.Error())
	}
	if !errors.Is(nonRetry, baseErr) || !errors.Is(nonRetry.Unwrap(), baseErr) {
		t.Errorf("nonRetryableError failed to unwrap base error")
	}
	if nonRetry.IsRetryable() {
		t.Errorf("nonRetryableError.IsRetryable() = true, want false")
	}
}
