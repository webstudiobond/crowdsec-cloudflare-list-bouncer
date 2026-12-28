package httputil_test

import (
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/webstudiobond/crowdsec-cloudflare-list-bouncer/internal/httputil"
)

type failingReader struct{}

func (failingReader) Read(_ []byte) (int, error) {
	return 0, errors.New("simulated read error")
}

type noopRoundTripper struct{}

func (noopRoundTripper) RoundTrip(_ *http.Request) (*http.Response, error) {
	return nil, errors.New("unused")
}

func TestNewDefaultClient(t *testing.T) {
	t.Run("clones default transport settings", func(t *testing.T) {
		client := httputil.NewDefaultClient(15 * time.Second)
		if client.Timeout != 15*time.Second {
			t.Fatalf("Timeout = %v, want 15s", client.Timeout)
		}

		transport, ok := client.Transport.(*http.Transport)
		if !ok {
			t.Fatalf("Transport type = %T, want *http.Transport", client.Transport)
		}
		if transport == http.DefaultTransport {
			t.Fatal("Transport must be cloned, not shared with http.DefaultTransport")
		}
		if transport.MaxIdleConns != 100 || transport.MaxIdleConnsPerHost != 20 || transport.IdleConnTimeout != 90*time.Second {
			t.Fatalf("unexpected pool settings: MaxIdleConns=%d MaxIdleConnsPerHost=%d IdleConnTimeout=%v",
				transport.MaxIdleConns, transport.MaxIdleConnsPerHost, transport.IdleConnTimeout)
		}
		if !transport.ForceAttemptHTTP2 || transport.TLSHandshakeTimeout <= 0 {
			t.Fatalf("expected HTTP/2 and TLSHandshakeTimeout defaults, got ForceAttemptHTTP2=%v TLSHandshakeTimeout=%v",
				transport.ForceAttemptHTTP2, transport.TLSHandshakeTimeout)
		}
	})

	t.Run("falls back when DefaultTransport is custom", func(t *testing.T) {
		prev := http.DefaultTransport
		http.DefaultTransport = noopRoundTripper{}
		t.Cleanup(func() {
			http.DefaultTransport = prev
		})

		client := httputil.NewDefaultClient(5 * time.Second)
		transport, ok := client.Transport.(*http.Transport)
		if !ok {
			t.Fatalf("Transport type = %T, want *http.Transport", client.Transport)
		}
		if !transport.ForceAttemptHTTP2 || transport.TLSHandshakeTimeout != 10*time.Second {
			t.Fatalf("unexpected fallback transport: ForceAttemptHTTP2=%v TLSHandshakeTimeout=%v",
				transport.ForceAttemptHTTP2, transport.TLSHandshakeTimeout)
		}
	})
}

func TestDrainBody(t *testing.T) {
	t.Run("nil reader is ignored", func(_ *testing.T) {
		httputil.DrainBody(nil)
	})

	t.Run("short reader drains to EOF", func(t *testing.T) {
		r := strings.NewReader("short payload")
		httputil.DrainBody(r)
		if r.Len() != 0 {
			t.Fatalf("remaining bytes = %d, want 0", r.Len())
		}
	})

	t.Run("oversized reader stops at drain limit", func(t *testing.T) {
		r := strings.NewReader(strings.Repeat("x", httputil.MaxErrorBodyBytes+512))
		httputil.DrainBody(r)
		if r.Len() != 512 {
			t.Fatalf("remaining bytes = %d, want 512", r.Len())
		}
	})

	t.Run("failing reader returns cleanly", func(_ *testing.T) {
		httputil.DrainBody(failingReader{})
	})
}

func TestTruncateText(t *testing.T) {
	tests := []struct {
		name     string
		text     string
		maxBytes int
		wantLen  int
	}{
		{name: "zero max returns empty", text: "abc", maxBytes: 0, wantLen: 0},
		{name: "negative max returns empty", text: "abc", maxBytes: -1, wantLen: 0},
		{name: "short text kept verbatim", text: "upstream failure", maxBytes: httputil.MaxErrorBodyBytes, wantLen: len("upstream failure")},
		{name: "ascii cut at limit", text: strings.Repeat("a", httputil.MaxErrorBodyBytes+50), maxBytes: httputil.MaxErrorBodyBytes, wantLen: httputil.MaxErrorBodyBytes},
		{name: "two byte runes not split", text: strings.Repeat("ж", httputil.MaxErrorBodyBytes), maxBytes: httputil.MaxErrorBodyBytes, wantLen: httputil.MaxErrorBodyBytes},
		{name: "three byte runes not split", text: strings.Repeat("€", httputil.MaxErrorBodyBytes), maxBytes: httputil.MaxErrorBodyBytes, wantLen: httputil.MaxErrorBodyBytes - 1},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := httputil.TruncateText(tc.text, tc.maxBytes)
			if len(got) != tc.wantLen {
				t.Fatalf("len = %d, want %d", len(got), tc.wantLen)
			}
			if !utf8.ValidString(got) {
				t.Fatalf("truncated text is not valid UTF-8: %q", got)
			}
			if !strings.HasPrefix(tc.text, got) {
				t.Fatalf("truncated text is not a prefix of input: %q", got)
			}
		})
	}
}

func TestReadErrorMessage(t *testing.T) {
	tests := []struct {
		reader   io.Reader
		name     string
		want     string
		maxBytes int
	}{
		{name: "nil reader", reader: nil, maxBytes: 64, want: ""},
		{name: "zero limit", reader: strings.NewReader("error"), maxBytes: 0, want: ""},
		{name: "trims short message", reader: strings.NewReader("  bad gateway \n"), maxBytes: 64, want: "bad gateway"},
		{name: "failing reader yields empty", reader: failingReader{}, maxBytes: 64, want: ""},
		{name: "truncates oversized ascii", reader: strings.NewReader(strings.Repeat("e", 80)), maxBytes: 16, want: strings.Repeat("e", 16)},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := httputil.ReadErrorMessage(tc.reader, tc.maxBytes); got != tc.want {
				t.Fatalf("ReadErrorMessage() = %q, want %q", got, tc.want)
			}
		})
	}

	t.Run("heals utf8 boundary with leading spaces", func(t *testing.T) {
		got := httputil.ReadErrorMessage(strings.NewReader("  "+strings.Repeat("€", 20)), 10)
		if !utf8.ValidString(got) || len(got) > 10 {
			t.Fatalf("ReadErrorMessage() = %q (len=%d), want valid UTF-8 <= 10 bytes", got, len(got))
		}
		if got != "€€" {
			t.Fatalf("ReadErrorMessage() = %q, want %q", got, "€€")
		}
	})

	t.Run("drains moderate remainder for keep-alive", func(t *testing.T) {
		reader := strings.NewReader(strings.Repeat("d", httputil.MaxErrorBodyBytes+1024))
		got := httputil.ReadErrorMessage(reader, httputil.MaxErrorBodyBytes)
		if len(got) != httputil.MaxErrorBodyBytes {
			t.Fatalf("len = %d, want %d", len(got), httputil.MaxErrorBodyBytes)
		}
		if reader.Len() != 0 {
			t.Fatalf("remaining bytes = %d, want 0", reader.Len())
		}
	})
}

func TestParseRetryAfter(t *testing.T) {
	if got := httputil.ParseRetryAfter(nil, time.Minute); got != 0 {
		t.Fatalf("nil resp = %v, want 0", got)
	}

	dated := &http.Response{
		Header: http.Header{
			"Date":        {"Sat, 01 Jan 2000 00:00:00 GMT"},
			"Retry-After": {"Sat, 01 Jan 2000 00:01:30 GMT"},
		},
	}
	if got := httputil.ParseRetryAfter(dated, 24*time.Hour); got != 90*time.Second {
		t.Fatalf("dated resp = %v, want 90s", got)
	}

	undated := &http.Response{
		Header: http.Header{
			"Retry-After": {"7"},
		},
	}
	if got := httputil.ParseRetryAfter(undated, 24*time.Hour); got != 7*time.Second {
		t.Fatalf("undated resp = %v, want 7s", got)
	}
}

func TestParseRetryAfterValue(t *testing.T) {
	reference := time.Date(2000, time.January, 1, 0, 0, 0, 0, time.UTC)

	tests := []struct {
		name     string
		value    string
		maxDelay time.Duration
		want     time.Duration
	}{
		{name: "empty header", value: "", maxDelay: 24 * time.Hour, want: 0},
		{name: "whitespace only", value: "   ", maxDelay: 24 * time.Hour, want: 0},
		{name: "zero max delay", value: "5", maxDelay: 0, want: 0},
		{name: "subsecond max delay capped", value: "1", maxDelay: 500 * time.Millisecond, want: 500 * time.Millisecond},
		{name: "delta-seconds", value: "5", maxDelay: 24 * time.Hour, want: 5 * time.Second},
		{name: "delta-seconds with padding", value: " 5 ", maxDelay: 24 * time.Hour, want: 5 * time.Second},
		{name: "zero delta-seconds", value: "0", maxDelay: 24 * time.Hour, want: 0},
		{name: "negative delta-seconds", value: "-3", maxDelay: 24 * time.Hour, want: 0},
		{name: "negative overflowing delta-seconds", value: "-99999999999999999999", maxDelay: 24 * time.Hour, want: 0},
		{name: "decimal seconds ignored", value: "1.5", maxDelay: 24 * time.Hour, want: 0},
		{name: "overflowing delta-seconds capped", value: "99999999999999999999", maxDelay: 24 * time.Hour, want: 24 * time.Hour},
		{name: "max int64 delta-seconds capped", value: "9223372036854775807", maxDelay: 24 * time.Hour, want: 24 * time.Hour},
		{name: "delta-seconds above cap capped", value: "90000", maxDelay: 24 * time.Hour, want: 24 * time.Hour},
		{name: "delta-seconds just below cap", value: "86399", maxDelay: 24 * time.Hour, want: 86399 * time.Second},
		{name: "rfc1123 http-date in future", value: "Sat, 01 Jan 2000 00:01:30 GMT", maxDelay: 24 * time.Hour, want: 90 * time.Second},
		{name: "rfc850 http-date in future", value: reference.Add(time.Minute).Format(time.RFC850), maxDelay: 24 * time.Hour, want: time.Minute},
		{name: "ansic http-date in future", value: reference.Add(time.Minute).Format(time.ANSIC), maxDelay: 24 * time.Hour, want: time.Minute},
		{name: "http-date in past", value: "Fri, 31 Dec 1999 23:59:59 GMT", maxDelay: 24 * time.Hour, want: 0},
		{name: "http-date equal to now", value: reference.Format(http.TimeFormat), maxDelay: 24 * time.Hour, want: 0},
		{name: "far-future http-date capped", value: "Mon, 01 Jan 2900 00:00:00 GMT", maxDelay: 24 * time.Hour, want: 24 * time.Hour},
		{name: "garbage", value: "soon", maxDelay: 24 * time.Hour, want: 0},
		{name: "mixed garbage", value: "5 seconds", maxDelay: 24 * time.Hour, want: 0},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := httputil.ParseRetryAfterValue(tc.value, reference, tc.maxDelay); got != tc.want {
				t.Fatalf("ParseRetryAfterValue(%q) = %v, want %v", tc.value, got, tc.want)
			}
		})
	}
}

func TestIsValidIdentifier(t *testing.T) {
	tests := []struct {
		input string
		want  bool
	}{
		{input: "", want: false},
		{input: "0123456789abcdef_XYZ-9", want: true},
		{input: "..", want: false},
		{input: "acc..bad", want: false},
		{input: "op/bad", want: false},
		{input: "op?x=1", want: false},
		{input: "acc bad", want: false},
	}

	for _, tc := range tests {
		if got := httputil.IsValidIdentifier(tc.input); got != tc.want {
			t.Errorf("IsValidIdentifier(%q) = %v, want %v", tc.input, got, tc.want)
		}
	}
}
