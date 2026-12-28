// Package httputil provides shared HTTP client defaults, bounded body handling,
// UTF-8-safe truncation, and Retry-After parsing for internal API clients.
package httputil

import (
	"errors"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

// MaxErrorBodyBytes caps error text retained from upstream responses for logs.
const MaxErrorBodyBytes = 4 * 1024

const (
	maxDrainBytes               = 4 * 1024
	defaultMaxIdleConns         = 100
	defaultMaxIdleConnsPerHost  = 20
	defaultIdleConnTimeout      = 90 * time.Second
	fallbackTLSHandshakeTimeout = 10 * time.Second
)

// NewDefaultClient returns an HTTP client based on a cloned DefaultTransport so
// HTTP/2, TLS handshake timeouts, dial timeouts, and proxy env defaults apply.
func NewDefaultClient(timeout time.Duration) *http.Client {
	var transport *http.Transport
	if base, ok := http.DefaultTransport.(*http.Transport); ok {
		transport = base.Clone()
	} else {
		transport = &http.Transport{
			TLSHandshakeTimeout: fallbackTLSHandshakeTimeout,
			ForceAttemptHTTP2:   true,
		}
	}
	transport.MaxIdleConns = defaultMaxIdleConns
	transport.MaxIdleConnsPerHost = defaultMaxIdleConnsPerHost
	transport.IdleConnTimeout = defaultIdleConnTimeout

	return &http.Client{
		Timeout:   timeout,
		Transport: transport,
	}
}

// DrainBody discards a bounded prefix of r so small unread responses preserve HTTP keep-alive.
func DrainBody(r io.Reader) {
	if r == nil {
		return
	}
	if _, err := io.Copy(io.Discard, io.LimitReader(r, maxDrainBytes)); err != nil {
		return
	}
}

// TruncateText cuts text to at most maxBytes without splitting a UTF-8 rune.
func TruncateText(text string, maxBytes int) string {
	if maxBytes <= 0 {
		return ""
	}
	if len(text) <= maxBytes {
		return text
	}

	limit := maxBytes
	for limit > 0 && !utf8.RuneStart(text[limit]) {
		limit--
	}
	return text[:limit]
}

// ReadErrorMessage reads at most maxBytes from r, drains a small remainder for keep-alive,
// and returns trimmed UTF-8-safe text.
func ReadErrorMessage(r io.Reader, maxBytes int) string {
	if r == nil || maxBytes <= 0 {
		return ""
	}

	bodyBytes, err := io.ReadAll(io.LimitReader(r, int64(maxBytes)+1))
	DrainBody(r)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(TruncateText(string(bodyBytes), maxBytes))
}

// ParseRetryAfter parses the Retry-After header relative to the Date header
// (or the current time when absent) and caps the result at maxDelay.
func ParseRetryAfter(resp *http.Response, maxDelay time.Duration) time.Duration {
	if resp == nil {
		return 0
	}

	refTime := time.Now()
	if date, err := http.ParseTime(resp.Header.Get("Date")); err == nil {
		refTime = date
	}
	return ParseRetryAfterValue(resp.Header.Get("Retry-After"), refTime, maxDelay)
}

// ParseRetryAfterValue parses RFC 9110 delta-seconds or HTTP-date values relative to now.
func ParseRetryAfterValue(value string, now time.Time, maxDelay time.Duration) time.Duration {
	if maxDelay <= 0 {
		return 0
	}

	trimmed := strings.TrimSpace(value)
	if trimmed == "" {
		return 0
	}

	if seconds, err := strconv.ParseInt(trimmed, 10, 64); err == nil || errors.Is(err, strconv.ErrRange) {
		if seconds <= 0 {
			return 0
		}
		maxSeconds := int64(maxDelay / time.Second)
		if maxSeconds <= 0 || seconds >= maxSeconds {
			return maxDelay
		}
		return time.Duration(seconds) * time.Second
	}

	retryAt, err := http.ParseTime(trimmed)
	if err != nil || !retryAt.After(now) {
		return 0
	}
	return min(retryAt.Sub(now), maxDelay)
}

// IsValidIdentifier reports whether s is a non-empty ASCII URL-safe identifier
// containing only letters, digits, hyphens, and underscores.
func IsValidIdentifier(s string) bool {
	if s == "" {
		return false
	}
	for i := range len(s) {
		c := s[i]
		isAlpha := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
		isDigit := c >= '0' && c <= '9'
		if !isAlpha && !isDigit && c != '-' && c != '_' {
			return false
		}
	}
	return true
}
