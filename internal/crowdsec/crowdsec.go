// Package crowdsec implements streaming communication with the CrowdSec Local API (LAPI)
// using the standard Go 1.27 encoding/json/v2 and jsontext engines.
package crowdsec

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/webstudiobond/crowdsec-cloudflare-list-bouncer/internal/httputil"
	"github.com/webstudiobond/crowdsec-cloudflare-list-bouncer/internal/retry"
)

const (
	defaultMaxResponseBodyBytes = 16 * 1024 * 1024
	defaultTimeout              = 30 * time.Second
	defaultMaxAttempts          = 5
	baseRetryDelay              = 500 * time.Millisecond
	maxRetryDelay               = 10 * time.Second
	maxRecordedRetryAfter       = 24 * time.Hour
	bouncerName                 = "crowdsec-cloudflare-list-bouncer"
	streamEndpointPath          = "v1/decisions/stream"
	decisionsEndpointPath       = "v1/decisions"
	testConnectionProbeIP       = "192.0.2.1"
)

func defaultNewRequestWithContext(ctx context.Context, method, rawURL string, body io.Reader) (*http.Request, error) {
	req, err := http.NewRequestWithContext(ctx, method, rawURL, body)
	if err != nil {
		return nil, fmt.Errorf("new request with context: %w", err)
	}
	return req, nil
}

var newRequestWithContext = defaultNewRequestWithContext

// Decision represents an individual remediation rule issued by CrowdSec.
type Decision struct {
	Origin   string `json:"origin"`
	Type     string `json:"type"`
	Scope    string `json:"scope"`
	Value    string `json:"value"`
	Scenario string `json:"scenario"`
	Duration string `json:"duration"`
	ID       int64  `json:"id"`
}

// APIError represents an unexpected or non-success HTTP status code from LAPI.
type APIError struct {
	Message    string
	StatusCode int
	retryAfter time.Duration
}

// Error formats the HTTP status, bounded response message, and advertised Retry-After delay.
func (e *APIError) Error() string {
	if e.retryAfter > 0 {
		return fmt.Sprintf("crowdsec lapi returned status %d: %s (retry after %s)", e.StatusCode, e.Message, e.retryAfter)
	}
	return fmt.Sprintf("crowdsec lapi returned status %d: %s", e.StatusCode, e.Message)
}

// IsRetryable reports whether the failure warrants an inline retry, deferring
// windows longer than maxRetryDelay to the caller.
func (e *APIError) IsRetryable() bool {
	if e.retryAfter > maxRetryDelay {
		return false
	}
	return e.StatusCode == http.StatusTooManyRequests || e.StatusCode >= 500
}

// RetryAfter returns the server-requested delay advertised via Retry-After.
func (e *APIError) RetryAfter() time.Duration {
	return e.retryAfter
}

type nonRetryableError struct {
	err error
}

func (e *nonRetryableError) Error() string {
	return e.err.Error()
}

func (e *nonRetryableError) Unwrap() error {
	return e.err
}

func (e *nonRetryableError) IsRetryable() bool {
	return false
}

// Client manages authenticated HTTP requests to the CrowdSec LAPI.
type Client struct {
	httpClient           *http.Client
	baseURL              string
	apiKey               string
	userAgent            string
	originsParam         string
	maxResponseBodyBytes int64
}

// NewClient constructs a LAPI client; origins filters decisions at the source
// and maxBodyBytes caps response memory usage to prevent exhaustion.
func NewClient(baseURL, apiKey, version string, origins []string, maxBodyBytes int64, customClient *http.Client) *Client {
	userAgent := bouncerName + "/dev"
	if version != "" {
		userAgent = bouncerName + "/" + version
	}

	client := customClient
	if client == nil {
		client = httputil.NewDefaultClient(defaultTimeout)
	}

	bodyLimit := maxBodyBytes
	if bodyLimit <= 0 {
		bodyLimit = defaultMaxResponseBodyBytes
	}

	return &Client{
		httpClient:           client,
		baseURL:              baseURL,
		apiKey:               apiKey,
		userAgent:            userAgent,
		originsParam:         formatOriginsParam(origins),
		maxResponseBodyBytes: bodyLimit,
	}
}

// TestConnection validates credentials and connectivity using a stateless
// single-IP decision lookup without retries or mutating LAPI's last_pull cursor.
func (c *Client) TestConnection(ctx context.Context) error {
	endpoint, err := c.buildEndpoint(decisionsEndpointPath, url.Values{"ip": {testConnectionProbeIP}})
	if err != nil {
		return fmt.Errorf("test connection: %w", err)
	}

	if err := c.doGet(ctx, endpoint, 1, nil); err != nil {
		return fmt.Errorf("test connection: %w", err)
	}
	return nil
}

func (c *Client) doGet(ctx context.Context, endpoint string, maxAttempts int, consume func(io.Reader) error) error {
	retryErr := retry.Do(ctx, maxAttempts, baseRetryDelay, maxRetryDelay, func(opCtx context.Context) (opErr error) {
		req, reqErr := newRequestWithContext(opCtx, http.MethodGet, endpoint, http.NoBody)
		if reqErr != nil {
			return fmt.Errorf("create crowdsec request: %w", reqErr)
		}

		req.Header.Set("X-Api-Key", c.apiKey)
		req.Header.Set("User-Agent", c.userAgent)
		req.Header.Set("Accept", "application/json")

		resp, doErr := c.httpClient.Do(req)
		if doErr != nil {
			return fmt.Errorf("execute crowdsec request: %w", doErr)
		}
		defer func() {
			if closeErr := resp.Body.Close(); closeErr != nil && opErr == nil {
				opErr = fmt.Errorf("close response body: %w", closeErr)
			}
		}()

		if resp.StatusCode != http.StatusOK {
			return &APIError{
				StatusCode: resp.StatusCode,
				Message:    httputil.ReadErrorMessage(resp.Body, httputil.MaxErrorBodyBytes),
				retryAfter: httputil.ParseRetryAfter(resp, maxRecordedRetryAfter),
			}
		}

		if consume == nil {
			httputil.DrainBody(resp.Body)
			return nil
		}

		if err := consume(resp.Body); err != nil {
			return &nonRetryableError{err: err}
		}
		return nil
	})

	if retryErr != nil {
		if nonRetry, ok := errors.AsType[*nonRetryableError](retryErr); ok {
			return nonRetry.err
		}
		return fmt.Errorf("execute request: %w", retryErr)
	}
	return nil
}

func (c *Client) buildEndpoint(endpointPath string, query url.Values) (string, error) {
	u, err := url.Parse(c.baseURL)
	if err != nil {
		return "", fmt.Errorf("parse base url: %w", err)
	}

	u.Path = strings.TrimRight(u.Path, "/") + "/" + strings.TrimLeft(endpointPath, "/")
	u.RawPath = ""
	u.RawQuery = query.Encode()
	u.Fragment = ""
	return u.String(), nil
}

func formatOriginsParam(origins []string) string {
	if len(origins) == 0 {
		return ""
	}

	unique := make([]string, 0, len(origins))
	for _, raw := range origins {
		for part := range strings.SplitSeq(raw, ",") {
			trimmed := strings.TrimSpace(part)
			if trimmed == "" || slices.Contains(unique, trimmed) {
				continue
			}
			unique = append(unique, trimmed)
		}
	}
	return strings.Join(unique, ",")
}
