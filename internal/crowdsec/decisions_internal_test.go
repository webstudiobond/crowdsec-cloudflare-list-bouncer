package crowdsec

import (
	"context"
	"encoding/json/jsontext"
	"errors"
	"strings"
	"testing"
)

func TestCallbackError(t *testing.T) {
	t.Parallel()

	baseErr := errors.New("callback failure")
	cbErr := &callbackError{err: baseErr}
	if cbErr.Error() != baseErr.Error() {
		t.Errorf("callbackError.Error() = %q, want %q", cbErr.Error(), baseErr.Error())
	}
	if !errors.Is(cbErr, baseErr) || !errors.Is(cbErr.Unwrap(), baseErr) {
		t.Errorf("callbackError failed to unwrap base error")
	}
}

func TestDecodeDecisionArray_PreCanceledContext(t *testing.T) {
	t.Parallel()

	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	dec := jsontext.NewDecoder(strings.NewReader(`[]`))
	count, err := decodeDecisionArray(ctx, dec, nil)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("error = %v, want context.Canceled", err)
	}
	if count != 0 {
		t.Fatalf("count = %d, want 0", count)
	}
}
