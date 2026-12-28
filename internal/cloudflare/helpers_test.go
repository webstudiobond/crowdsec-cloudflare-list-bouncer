package cloudflare_test

import (
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/webstudiobond/crowdsec-cloudflare-list-bouncer/internal/cloudflare"
)

const testAuth = "cf-auth-scripted"

type roundTripFunc func(req *http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(req *http.Request) (*http.Response, error) {
	return f(req)
}

type errCloser struct {
	io.Reader
}

func (e *errCloser) Close() error {
	return errors.New("simulated close failure")
}

type errReader struct{}

func (e *errReader) Read(_ []byte) (int, error) {
	return 0, errors.New("simulated read failure")
}

func (e *errReader) Close() error {
	return nil
}

type scriptedResponse struct {
	err     error
	rawBody io.ReadCloser
	header  http.Header
	body    string
	status  int
}

type capturedRequest struct {
	userAgent     string
	url           string
	method        string
	body          string
	authorization string
}

type scriptedTransport struct {
	steps    []scriptedResponse
	requests []capturedRequest
	baseURL  string
	fallback scriptedResponse
}

func (s *scriptedTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	body, err := io.ReadAll(io.LimitReader(req.Body, 1<<20))
	if err != nil {
		return nil, err
	}
	s.requests = append(s.requests, capturedRequest{
		authorization: req.Header.Get("Authorization"),
		userAgent:     req.Header.Get("User-Agent"),
		url:           strings.TrimPrefix(req.URL.String(), s.baseURL),
		method:        req.Method,
		body:          string(body),
	})

	step := s.fallback
	if len(s.requests) <= len(s.steps) {
		step = s.steps[len(s.requests)-1]
	} else if step.status == 0 && step.err == nil {
		step = jsonResponse(http.StatusNotImplemented, apiErrorBody(7003, "unexpected request"))
	}
	if step.err != nil {
		return nil, step.err
	}
	if step.rawBody != nil {
		return &http.Response{StatusCode: step.status, Header: step.header, Body: step.rawBody}, nil
	}

	return &http.Response{
		StatusCode: step.status,
		Header:     step.header,
		Body:       io.NopCloser(strings.NewReader(step.body)),
	}, nil
}

func (s *scriptedTransport) requestURLs() []string {
	urls := make([]string, 0, len(s.requests))
	for _, request := range s.requests {
		urls = append(urls, request.method+" "+request.url)
	}
	return urls
}

func assertRequests(t *testing.T, transport *scriptedTransport, want ...string) {
	t.Helper()

	got := transport.requestURLs()
	if !slices.Equal(got, want) {
		t.Fatalf("requests = %q, want %q", got, want)
	}
}

func requestQuery(t *testing.T, requestURL string) url.Values {
	t.Helper()

	parsed, err := url.Parse(requestURL)
	if err != nil {
		t.Fatalf("parse request url %q: %v", requestURL, err)
	}
	return parsed.Query()
}

func newScriptedClient(steps ...scriptedResponse) (*cloudflare.Client, *scriptedTransport) {
	transport := &scriptedTransport{steps: steps, baseURL: "https://api.example.com/v4/"}
	client := cloudflare.NewClient(testAuth, &http.Client{Transport: transport})
	client.SetBaseURL(transport.baseURL)

	return client, transport
}

func jsonResponse(status int, body string) scriptedResponse {
	return scriptedResponse{status: status, header: make(http.Header), body: body}
}

func withHeader(response scriptedResponse, key, value string) scriptedResponse {
	response.header.Set(key, value)
	return response
}

func withRetryAfter(response scriptedResponse, value string) scriptedResponse {
	return withHeader(response, "Retry-After", value)
}

func envelopeBody(success bool, apiErrors, result string) string {
	return fmt.Sprintf(`{"success":%t,"errors":%s,"messages":[],"result":%s}`, success, apiErrors, result)
}

func apiErrorBody(code int, message string) string {
	return envelopeBody(false, fmt.Sprintf(`[{"code":%d,"message":%q}]`, code, message), "null")
}

func successBody(result string) string {
	return envelopeBody(true, "[]", result)
}

func operationAccepted(operationID string) string {
	return successBody(`{"operation_id":"` + operationID + `"}`)
}

func operationResult(operationID, status, operationErr string) string {
	result := `{"id":"` + operationID + `","status":"` + status + `"`
	if operationErr != "" {
		result += `,"error":"` + operationErr + `"`
	}
	return successBody(result + `}`)
}

func pageItemID(index int) string {
	return "item-" + strconv.Itoa(index)
}

func itemsPage(after string, ips ...string) string {
	var b strings.Builder
	b.WriteString(`{"success":true,"result":[`)
	for i, ip := range ips {
		if i > 0 {
			b.WriteString(",")
		}
		fmt.Fprintf(&b, `{"id":"%s","ip":"%s","comment":"crowdsec:test"}`, pageItemID(i), ip)
	}
	fmt.Fprintf(&b, `],"result_info":{"cursors":{"after":%q,"before":""}},"errors":[],"messages":[]}`, after)

	return b.String()
}

func uniqueIDs(prefix string, count int) []string {
	ids := make([]string, 0, count)
	for i := range count {
		ids = append(ids, prefix+strconv.Itoa(i))
	}
	return ids
}
