package cloudflare

import (
	"encoding/json/jsontext"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"
)

func TestEscapeSegment(t *testing.T) {
	tests := []struct {
		name    string
		segment string
		want    string
	}{
		{
			name:    "plain segment is kept",
			segment: "accounts",
			want:    "accounts",
		},
		{
			name:    "slash is escaped",
			segment: "list/1",
			want:    "list%2F1",
		},
		{
			name:    "query and fragment characters are escaped",
			segment: "op?x=1#y",
			want:    "op%3Fx=1%23y",
		},
		{
			name:    "spaces and non-ascii letters are percent-encoded",
			segment: "a b é",
			want:    "a%20b%20%C3%A9",
		},
		{
			name:    "percent sign is escaped",
			segment: "100%",
			want:    "100%25",
		},
		{
			name:    "empty segment is preserved",
			segment: "",
			want:    "",
		},
		{
			name:    "single dot segment is percent-encoded",
			segment: ".",
			want:    "%2E",
		},
		{
			name:    "double dot segment is percent-encoded",
			segment: "..",
			want:    "%2E%2E",
		},
		{
			name:    "dots inside a longer segment are kept",
			segment: "op..id.",
			want:    "op..id.",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := escapeSegment(tc.segment); got != tc.want {
				t.Fatalf("escapeSegment(%q) = %q, want %q", tc.segment, got, tc.want)
			}
		})
	}
}

func TestListsPath(t *testing.T) {
	tests := []struct {
		name     string
		account  string
		want     string
		segments []string
	}{
		{
			name:    "list detail without extra segments",
			account: "acc-path-detail",
			want:    "accounts/acc-path-detail/rules/lists",
		},
		{
			name:     "list items",
			account:  "acc-path-items",
			want:     "accounts/acc-path-items/rules/lists/list-1/items",
			segments: []string{"list-1", "items"},
		},
		{
			name:     "bulk operation with hostile identifier",
			account:  "acc/1",
			want:     "accounts/acc%2F1/rules/lists/bulk_operations/..%2Fop%3Fx=1",
			segments: []string{"bulk_operations", "../op?x=1"},
		},
		{
			name:     "parent directory identifier cannot climb out of the operations path",
			account:  "acc-path-parent",
			want:     "accounts/acc-path-parent/rules/lists/bulk_operations/%2E%2E",
			segments: []string{"bulk_operations", ".."},
		},
		{
			name:    "current directory account identifier is neutralised",
			account: ".",
			want:    "accounts/%2E/rules/lists",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := listsPath(tc.account, tc.segments...); got != tc.want {
				t.Fatalf("listsPath() = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestReadResponseBody(t *testing.T) {
	t.Run("reads a body within the limit", func(t *testing.T) {
		resp := &http.Response{Body: io.NopCloser(strings.NewReader(`{"success":true}`))}

		body, err := readResponseBody(resp)
		if err != nil {
			t.Fatalf("readResponseBody() unexpected error: %v", err)
		}
		if string(body) != `{"success":true}` {
			t.Fatalf("body = %q, want the original payload", body)
		}
	})

	t.Run("reads a body exactly at the limit", func(t *testing.T) {
		payload := strings.Repeat("x", maxResponseBodyBytes)
		resp := &http.Response{Body: io.NopCloser(strings.NewReader(payload))}

		body, err := readResponseBody(resp)
		if err != nil {
			t.Fatalf("readResponseBody() unexpected error: %v", err)
		}
		if len(body) != maxResponseBodyBytes {
			t.Fatalf("body length = %d, want %d", len(body), maxResponseBodyBytes)
		}
	})

	t.Run("rejects a body above the limit", func(t *testing.T) {
		resp := &http.Response{Body: io.NopCloser(strings.NewReader(strings.Repeat("x", maxResponseBodyBytes+1)))}

		_, err := readResponseBody(resp)
		if err == nil || !strings.Contains(err.Error(), "response body exceeds") {
			t.Fatalf("readResponseBody() error = %v, want a size limit error", err)
		}
	})

	t.Run("wraps read failures", func(t *testing.T) {
		resp := &http.Response{Body: io.NopCloser(failingReader{})}

		_, err := readResponseBody(resp)
		if !errors.Is(err, errFailingReader) || !strings.Contains(err.Error(), "read response body") {
			t.Fatalf("readResponseBody() error = %v, want a wrapped read failure", err)
		}
	})
}

func TestDecodeResponse(t *testing.T) {
	tests := []struct {
		name              string
		body              string
		wantMessage       string
		header            http.Header
		wantCodes         []int
		status            int
		wantItems         int
		wantRetryAfter    time.Duration
		wantErr           bool
		wantDecodeFailure bool
	}{
		{
			name:      "non-2xx status yields a response error",
			body:      apiErrorBody(1000, "bad input"),
			status:    http.StatusNotFound,
			wantCodes: []int{1000},
			wantErr:   true,
		},
		{
			name:   "empty body on 2xx succeeds",
			body:   "",
			status: http.StatusOK,
		},
		{
			name:              "malformed json fails",
			body:              "not-a-json-object",
			status:            http.StatusOK,
			wantErr:           true,
			wantDecodeFailure: true,
		},
		{
			name:      "2xx with envelope errors fails",
			body:      `{"success":true,"errors":[{"code":1000,"message":"rejected anyway"}],"messages":[],"result":null}`,
			status:    http.StatusOK,
			wantCodes: []int{1000},
			wantErr:   true,
		},
		{
			name:        "2xx with success false fails",
			body:        emptyFailureBody(),
			status:      http.StatusOK,
			wantMessage: emptyFailureBody(),
			wantErr:     true,
		},
		{
			name:      "2xx success decodes the result",
			body:      successBody(`[{"id":"item-0","ip":"198.51.100.21"},{"id":"item-1","ip":"198.51.100.22"}]`),
			status:    http.StatusOK,
			wantItems: 2,
		},
		{
			name:           "retry-after is recorded on a 2xx envelope error",
			body:           `{"success":false,"errors":[{"code":1000,"message":"quota"}],"messages":[],"result":null}`,
			header:         http.Header{"Retry-After": {"9"}},
			status:         http.StatusOK,
			wantCodes:      []int{1000},
			wantRetryAfter: 9 * time.Second,
			wantErr:        true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			header := tc.header
			if header == nil {
				header = make(http.Header)
			}

			var envelope APIResponse[[]ListItem]
			err := decodeResponse(&http.Response{StatusCode: tc.status, Header: header}, []byte(tc.body), &envelope)
			if (err != nil) != tc.wantErr {
				t.Fatalf("decodeResponse() error = %v, wantErr %v", err, tc.wantErr)
			}
			if len(envelope.Result) != tc.wantItems {
				t.Errorf("decoded items = %d, want %d", len(envelope.Result), tc.wantItems)
			}
			if !tc.wantErr {
				return
			}
			if tc.wantDecodeFailure {
				var decodeFailure *ResponseError
				if errors.As(err, &decodeFailure) || !strings.Contains(err.Error(), "unmarshal cloudflare response") {
					t.Fatalf("decodeResponse() error = %v, want a decoding failure", err)
				}
				return
			}

			var responseErr *ResponseError
			if !errors.As(err, &responseErr) {
				t.Fatalf("decodeResponse() error = %v, want a *ResponseError", err)
			}
			if responseErr.StatusCode != tc.status {
				t.Errorf("StatusCode = %d, want %d", responseErr.StatusCode, tc.status)
			}
			if responseErr.Message != tc.wantMessage {
				t.Errorf("Message = %q, want %q", responseErr.Message, tc.wantMessage)
			}
			if responseErr.RetryAfter() != tc.wantRetryAfter {
				t.Errorf("RetryAfter() = %v, want %v", responseErr.RetryAfter(), tc.wantRetryAfter)
			}
			for _, code := range tc.wantCodes {
				if !responseErr.HasCode(code) {
					t.Errorf("error %q is missing code %d", err, code)
				}
			}
		})
	}
}

func TestDecodeResponse_ResetsTarget(t *testing.T) {
	envelope := APIResponse[[]ListItem]{
		Result:     []ListItem{{ID: "item-stale", IP: "198.51.100.99"}},
		Errors:     []APIError{{Code: 1000, Message: "stale failure"}},
		Messages:   jsontext.Value(`["stale"]`),
		ResultInfo: ResultInfo{Cursors: Cursors{After: "cursor-stale"}},
	}
	body := []byte(`{"success":true,"result":[{"id":"item-fresh","ip":"198.51.100.23"}]}`)

	err := decodeResponse(&http.Response{StatusCode: http.StatusOK, Header: make(http.Header)}, body, &envelope)
	if err != nil {
		t.Fatalf("decodeResponse() unexpected error: %v", err)
	}
	if len(envelope.Result) != 1 || envelope.Result[0].ID != "item-fresh" {
		t.Errorf("result = %+v, want only the freshly decoded item", envelope.Result)
	}
	if len(envelope.Errors) != 0 || envelope.Messages != nil || envelope.ResultInfo.Cursors.After != "" {
		t.Errorf("stale envelope state survived decoding: %+v", envelope)
	}
	if !envelope.Success {
		t.Errorf("Success = false, want the decoded flag")
	}
}

func TestReadErrorBody(t *testing.T) {
	t.Run("normal body", func(t *testing.T) {
		got := readErrorBody(strings.NewReader("gateway error"))
		if string(got) != "gateway error" {
			t.Fatalf("got %q, want gateway error", got)
		}
	})

	t.Run("oversized body is capped", func(t *testing.T) {
		got := readErrorBody(strings.NewReader(strings.Repeat("x", maxErrorResponseBytes+100)))
		if len(got) != maxErrorResponseBytes {
			t.Fatalf("len = %d, want %d", len(got), maxErrorResponseBytes)
		}
	})

	t.Run("read failure returns nil", func(t *testing.T) {
		if got := readErrorBody(failingReader{}); got != nil {
			t.Fatalf("got %q, want nil", got)
		}
	})
}
