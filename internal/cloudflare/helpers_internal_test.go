package cloudflare

import (
	"errors"
	"fmt"
	"testing"
)

var (
	errFailingReader    = errors.New("simulated read failure")
	errSimulatedMarshal = errors.New("simulated marshal error")
)

type failingReader struct{}

func (failingReader) Read(_ []byte) (int, error) {
	return 0, errFailingReader
}

func mockJSONMarshalFail(_ any) ([]byte, error) {
	return nil, errSimulatedMarshal
}

func stubJSONMarshal(t *testing.T) {
	t.Helper()

	previous := jsonMarshal
	jsonMarshal = mockJSONMarshalFail
	t.Cleanup(func() {
		jsonMarshal = previous
	})
}

func wrappedResponseError(statusCode int, message string, apiErrors ...APIError) error {
	return fmt.Errorf("execute request: %w", &ResponseError{StatusCode: statusCode, Message: message, Errors: apiErrors})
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

func emptyFailureBody() string {
	return envelopeBody(false, "[]", "null")
}
