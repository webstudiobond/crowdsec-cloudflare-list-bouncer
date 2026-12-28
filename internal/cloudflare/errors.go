package cloudflare

import (
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/webstudiobond/crowdsec-cloudflare-list-bouncer/internal/httputil"
)

// Cloudflare API error codes handled specially by retry and pagination logic.
const (
	CodeRateLimited   = 10040
	CodeExpiredCursor = 10027
)

const (
	maxInlineRetryAfter   = 30 * time.Second
	maxRecordedRetryAfter = 24 * time.Hour
	maxErrorBodyBytes     = httputil.MaxErrorBodyBytes
)

// Sentinel errors returned for Cloudflare list, bulk operation, and pagination failures.
var (
	ErrListNotFound     = errors.New("cloudflare list not found")
	ErrOperationFailed  = errors.New("cloudflare bulk operation failed")
	ErrOperationTimeout = errors.New("cloudflare bulk operation timed out")
	ErrPagination       = errors.New("cloudflare pagination aborted")
)

// APIError represents an error entry returned in the Cloudflare response envelope.
type APIError struct {
	Message string `json:"message"`
	Code    int    `json:"code"`
}

// ResponseError describes a failure reported by the Cloudflare API, whether
// through an HTTP status code or through errors embedded in a 2xx envelope.
type ResponseError struct {
	Message    string
	Errors     []APIError
	StatusCode int
	retryAfter time.Duration
}

// Error formats the HTTP status code, any detailed API error descriptions,
// and the server-requested delay when one was advertised.
func (e *ResponseError) Error() string {
	var b strings.Builder
	fmt.Fprintf(&b, "cloudflare api status %d: ", e.StatusCode)
	if len(e.Errors) == 0 {
		b.WriteString(e.Message)
	} else {
		for i, apiErr := range e.Errors {
			if i > 0 {
				b.WriteString("; ")
			}
			fmt.Fprintf(&b, "[%d] %s", apiErr.Code, apiErr.Message)
		}
	}
	if e.retryAfter > 0 {
		b.WriteString(" (retry after ")
		b.WriteString(e.retryAfter.String())
		b.WriteString(")")
	}
	return b.String()
}

// IsRetryable reports whether a request may be retried inline, excluding quota
// rejections (10040) and long waits so callers can arm a cooldown instead.
func (e *ResponseError) IsRetryable() bool {
	if e.HasCode(CodeRateLimited) || e.retryAfter > maxInlineRetryAfter {
		return false
	}
	return e.StatusCode == http.StatusTooManyRequests || e.StatusCode >= 500
}

// RetryAfter returns the delay requested by the server through the Retry-After
// header. It is reported for every status so upper layers can size a cooldown.
func (e *ResponseError) RetryAfter() time.Duration {
	return e.retryAfter
}

// HasCode reports whether the Cloudflare envelope listed the given API error code.
func (e *ResponseError) HasCode(code int) bool {
	return slices.ContainsFunc(e.Errors, func(apiErr APIError) bool {
		return apiErr.Code == code
	})
}

func newResponseError(resp *http.Response, body []byte) *ResponseError {
	responseErr := &ResponseError{
		StatusCode: resp.StatusCode,
		retryAfter: httputil.ParseRetryAfter(resp, maxRecordedRetryAfter),
	}

	var errEnvelope APIResponse[jsontext.Value]
	if err := json.Unmarshal(body, &errEnvelope); err == nil && len(errEnvelope.Errors) > 0 {
		for i := range errEnvelope.Errors {
			errEnvelope.Errors[i].Message = httputil.TruncateText(errEnvelope.Errors[i].Message, maxErrorBodyBytes)
		}
		responseErr.Errors = errEnvelope.Errors
		return responseErr
	}

	responseErr.Message = httputil.TruncateText(strings.TrimSpace(string(body)), maxErrorBodyBytes)
	return responseErr
}

func isExpiredCursor(err error) bool {
	var responseErr *ResponseError
	if !errors.As(err, &responseErr) || responseErr.StatusCode != http.StatusBadRequest {
		return false
	}
	return responseErr.HasCode(CodeExpiredCursor) || mentionsCursor(responseErr)
}

func mentionsCursor(responseErr *ResponseError) bool {
	return containsCursorText(responseErr.Message) || slices.ContainsFunc(responseErr.Errors, func(apiErr APIError) bool {
		return containsCursorText(apiErr.Message)
	})
}

func containsCursorText(message string) bool {
	return strings.Contains(strings.ToLower(message), "cursor")
}
