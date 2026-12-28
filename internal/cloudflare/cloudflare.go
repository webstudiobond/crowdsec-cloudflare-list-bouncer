// Package cloudflare provides an API v4 client for Cloudflare Account-level
// Rules Lists with batching, operation polling, and rate-limit handling.
package cloudflare

import (
	"bytes"
	"context"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/webstudiobond/crowdsec-cloudflare-list-bouncer/internal/httputil"
	"github.com/webstudiobond/crowdsec-cloudflare-list-bouncer/internal/retry"
)

const (
	defaultBaseURL        = "https://api.cloudflare.com/client/v4/"
	defaultTimeout        = 30 * time.Second
	maxResponseBodyBytes  = 16 * 1024 * 1024
	maxErrorResponseBytes = 64 * 1024
	maxAttempts           = 5
	baseDelay             = 500 * time.Millisecond
	userAgent             = "crowdsec-cloudflare-list-bouncer"
)

// APIResponse encapsulates the Cloudflare v4 envelope. Messages stays raw JSON
// because Cloudflare emits either strings or objects depending on the endpoint.
type APIResponse[T any] struct {
	Result     T              `json:"result"`
	ResultInfo ResultInfo     `json:"result_info"`
	Errors     []APIError     `json:"errors"`
	Messages   jsontext.Value `json:"messages"`
	Success    bool           `json:"success"`
}

// ResultInfo carries the pagination metadata Cloudflare attaches to paginated results.
type ResultInfo struct {
	Cursors Cursors `json:"cursors"`
}

// Cursors are the opaque pagination tokens Cloudflare returns with a page of list items.
type Cursors struct {
	After  string `json:"after"`
	Before string `json:"before"`
}

// Client manages authenticated HTTP requests to the Cloudflare API v4.
type Client struct {
	httpClient *http.Client
	baseURL    string
	token      string
}

// NewClient constructs a Cloudflare API client with token authorization and optimized connection pooling.
func NewClient(token string, customClient *http.Client) *Client {
	client := customClient
	if client == nil {
		client = httputil.NewDefaultClient(defaultTimeout)
	}

	return &Client{
		httpClient: client,
		baseURL:    defaultBaseURL,
		token:      token,
	}
}

// SetBaseURL overrides the API base URL, facilitating local mocking in tests.
func (c *Client) SetBaseURL(baseURL string) {
	if !strings.HasSuffix(baseURL, "/") {
		c.baseURL = baseURL + "/"
	} else {
		c.baseURL = baseURL
	}
}

// TestConnection verifies that the API token is valid and the destination list exists and is accessible.
func (c *Client) TestConnection(ctx context.Context, accountID, listID string) error {
	if err := validateListTarget(accountID, listID); err != nil {
		return fmt.Errorf("test connection: %w", err)
	}

	var respEnvelope APIResponse[jsontext.Value]

	err := doWithRetry(ctx, c, http.MethodGet, listsPath(accountID, listID), nil, &respEnvelope)
	if err != nil {
		var errResp *ResponseError
		if errors.As(err, &errResp) && errResp.StatusCode == http.StatusNotFound {
			return fmt.Errorf("%w: list %s under account %s", ErrListNotFound, listID, accountID)
		}
		return fmt.Errorf("test connection to list %s: %w", listID, err)
	}

	return nil
}

func doWithRetry[T any](ctx context.Context, client *Client, method, path string, body []byte, target *APIResponse[T]) error {
	endpoint := client.baseURL + path

	retryErr := retry.Do(ctx, maxAttempts, baseDelay, maxInlineRetryAfter, func(opCtx context.Context) (opErr error) {
		var bodyReader io.Reader = http.NoBody
		if len(body) > 0 {
			bodyReader = bytes.NewReader(body)
		}

		req, reqErr := http.NewRequestWithContext(opCtx, method, endpoint, bodyReader)
		if reqErr != nil {
			return fmt.Errorf("create cloudflare request: %w", reqErr)
		}

		req.Header.Set("Authorization", "Bearer "+client.token)
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("User-Agent", userAgent)

		resp, doErr := client.httpClient.Do(req)
		if doErr != nil {
			return fmt.Errorf("execute cloudflare request: %w", doErr)
		}
		defer func() {
			if closeErr := resp.Body.Close(); closeErr != nil && opErr == nil {
				opErr = fmt.Errorf("close response body: %w", closeErr)
			}
		}()

		if resp.StatusCode < 200 || resp.StatusCode >= 300 {
			return newResponseError(resp, readErrorBody(resp.Body))
		}

		respBytes, readErr := readResponseBody(resp)
		if readErr != nil {
			return readErr
		}

		return decodeResponse(resp, respBytes, target)
	})

	if retryErr != nil {
		return fmt.Errorf("execute request: %w", retryErr)
	}

	return nil
}

func decodeResponse[T any](resp *http.Response, body []byte, target *APIResponse[T]) error {
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return newResponseError(resp, body)
	}
	if len(body) == 0 {
		return nil
	}

	*target = APIResponse[T]{}
	if err := json.Unmarshal(body, target); err != nil {
		return fmt.Errorf("unmarshal cloudflare response: %w", err)
	}
	if !target.Success || len(target.Errors) > 0 {
		return newResponseError(resp, body)
	}
	return nil
}

func readErrorBody(r io.Reader) []byte {
	bodyBytes, err := io.ReadAll(io.LimitReader(r, maxErrorResponseBytes))
	httputil.DrainBody(r)
	if err != nil {
		return nil
	}
	return bodyBytes
}

func readResponseBody(resp *http.Response) ([]byte, error) {
	bodyBytes, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBodyBytes+1))
	if err != nil {
		return nil, fmt.Errorf("read response body: %w", err)
	}
	if len(bodyBytes) > maxResponseBodyBytes {
		return nil, fmt.Errorf("response body exceeds %d bytes", maxResponseBodyBytes)
	}
	return bodyBytes, nil
}

func listsPath(accountID string, segments ...string) string {
	size := len("accounts/") + len(accountID) + len("/rules/lists")
	for _, segment := range segments {
		size += len(segment) + 1
	}

	var path strings.Builder
	path.Grow(size)
	path.WriteString("accounts/")
	path.WriteString(escapeSegment(accountID))
	path.WriteString("/rules/lists")
	for _, segment := range segments {
		path.WriteByte('/')
		path.WriteString(escapeSegment(segment))
	}
	return path.String()
}

func validateListTarget(accountID, listID string) error {
	if err := validateIdentifier("account id", accountID); err != nil {
		return err
	}
	return validateIdentifier("list id", listID)
}

func validateIdentifier(kind, value string) error {
	if !httputil.IsValidIdentifier(value) {
		return fmt.Errorf("invalid cloudflare %s %q", kind, httputil.TruncateText(value, 64))
	}
	return nil
}

func escapeSegment(segment string) string {
	switch segment {
	case ".":
		return "%2E"
	case "..":
		return "%2E%2E"
	}
	return url.PathEscape(segment)
}
