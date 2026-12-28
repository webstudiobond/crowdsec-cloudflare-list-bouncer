package crowdsec_test

import (
	"errors"
	"io"
	"net/http"
	"strings"

	"github.com/webstudiobond/crowdsec-cloudflare-list-bouncer/internal/crowdsec"
)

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

type retryableCallbackError struct {
	msg string
}

func (e *retryableCallbackError) Error() string {
	return e.msg
}

func (e *retryableCallbackError) IsRetryable() bool {
	return true
}

func jsonResponse(status int, body string) *http.Response {
	return &http.Response{
		StatusCode: status,
		Body:       io.NopCloser(strings.NewReader(body)),
		Header:     make(http.Header),
	}
}

func newTestClient(transport http.RoundTripper, origins []string, maxBodyBytes int64) *crowdsec.Client {
	return crowdsec.NewClient(
		"https://lapi.example.com",
		"dummy-lapi-auth-key",
		"test-version",
		origins,
		maxBodyBytes,
		&http.Client{Transport: transport},
	)
}
