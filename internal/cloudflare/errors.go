package cloudflare

import (
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

// CodeRateLimited is reported with HTTP 429 once the account exhausts its list
// modification quota. The quota is account-wide and can last up to a day, so
// the only sensible response is a cooldown rather than another attempt.
const CodeRateLimited = 10040

// CodeExpiredCursor marks a pagination cursor that Cloudflare no longer accepts.
const CodeExpiredCursor = 10027

const (
	maxInlineRetryAfter   = 30 * time.Second
	maxRecordedRetryAfter = 24 * time.Hour
	maxRetryAfterSeconds  = int64(maxRecordedRetryAfter / time.Second)
	maxErrorBodyBytes     = 4 * 1024
)

// ErrListNotFound indicates that the configured Cloudflare list ID does not exist.
var ErrListNotFound = errors.New("cloudflare list not found")

// ErrOperationFailed signals that Cloudflare finished a bulk operation unsuccessfully.
var ErrOperationFailed = errors.New("cloudflare bulk operation failed")

// ErrOperationTimeout signals that a bulk operation did not reach a terminal
// status within the client's wait budget; the operation may still complete later.
var ErrOperationTimeout = errors.New("cloudflare bulk operation timed out")

// ErrPagination signals that a paginated listing could not be completed reliably,
// either because Cloudflare repeated a cursor or exceeded the page budget.
var ErrPagination = errors.New("cloudflare pagination aborted")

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

// IsRetryable reports whether the request may be repeated inline. Quota
// rejections and server-requested waits longer than the inline budget are
// excluded, so callers can arm a cooldown instead of hammering the API.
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
		retryAfter: parseRetryAfter(resp.Header.Get("Retry-After"), responseReferenceTime(resp)),
	}

	var errEnvelope APIResponse[jsontext.Value]
	if err := json.Unmarshal(body, &errEnvelope); err == nil && len(errEnvelope.Errors) > 0 {
		for i := range errEnvelope.Errors {
			errEnvelope.Errors[i].Message = truncateErrorText(errEnvelope.Errors[i].Message)
		}
		responseErr.Errors = errEnvelope.Errors
		return responseErr
	}

	responseErr.Message = truncateErrorText(strings.TrimSpace(string(body)))
	return responseErr
}

func responseReferenceTime(resp *http.Response) time.Time {
	if date, err := http.ParseTime(resp.Header.Get("Date")); err == nil {
		return date
	}
	return time.Now()
}

func parseRetryAfter(value string, now time.Time) time.Duration {
	trimmed := strings.TrimSpace(value)
	if trimmed == "" {
		return 0
	}

	if seconds, err := strconv.ParseInt(trimmed, 10, 64); err == nil || errors.Is(err, strconv.ErrRange) {
		if seconds <= 0 {
			return 0
		}
		return time.Duration(min(seconds, maxRetryAfterSeconds) * int64(time.Second))
	}

	retryAt, err := http.ParseTime(trimmed)
	if err != nil || !retryAt.After(now) {
		return 0
	}
	return min(retryAt.Sub(now), maxRecordedRetryAfter)
}

func truncateErrorText(text string) string {
	if len(text) <= maxErrorBodyBytes {
		return text
	}

	limit := maxErrorBodyBytes
	for limit > 0 && !utf8.RuneStart(text[limit]) {
		limit--
	}
	return text[:limit]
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
