package crowdsec

import (
	"context"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"net/url"
)

type callbackError struct {
	err error
}

func (e *callbackError) Error() string {
	return e.err.Error()
}

func (e *callbackError) Unwrap() error {
	return e.err
}

// ListDecisionsFunc streams active decisions from the LAPI query endpoint,
// optionally filtered by origins, without materializing the full response slice.
func (c *Client) ListDecisionsFunc(
	ctx context.Context,
	origins []string,
	onDecision func(Decision) error,
) (int, error) {
	query := make(url.Values)
	if param := formatOriginsParam(origins); param != "" {
		query.Set("origins", param)
	}

	endpoint, err := c.buildEndpoint(decisionsEndpointPath, query)
	if err != nil {
		return 0, fmt.Errorf("list decisions: %w", err)
	}

	var count int
	err = c.doGet(ctx, endpoint, defaultMaxAttempts, func(r io.Reader) error {
		var decodeErr error
		count, decodeErr = decodeDecisions(ctx, r, c.maxResponseBodyBytes, onDecision)
		return decodeErr
	})
	if err != nil {
		return count, fmt.Errorf("list decisions: %w", err)
	}
	return count, nil
}

// ListDecisions fetches active decisions from the LAPI query endpoint,
// optionally filtered by origins.
func (c *Client) ListDecisions(ctx context.Context, origins []string) ([]Decision, error) {
	var decisions []Decision
	_, err := c.ListDecisionsFunc(ctx, origins, func(d Decision) error {
		decisions = append(decisions, d)
		return nil
	})
	if err != nil {
		return nil, err
	}
	return decisions, nil
}

func decodeDecisions(ctx context.Context, r io.Reader, limit int64, onDecision func(Decision) error) (int, error) {
	limited := &io.LimitedReader{R: r, N: limit + 1}
	dec := jsontext.NewDecoder(limited)
	count, err := decodeDecisionArray(ctx, dec, onDecision)
	return count, checkLimitAndEOF(dec, limited, limit, err)
}

func decodeDecisionArray(ctx context.Context, dec *jsontext.Decoder, onDecision func(Decision) error) (int, error) {
	if err := ctx.Err(); err != nil {
		return 0, fmt.Errorf("context canceled: %w", err)
	}

	tok, err := dec.ReadToken()
	if err != nil {
		return 0, err
	}
	if tok.Kind() == 'n' {
		return 0, nil
	}
	if tok.Kind() != '[' {
		return 0, fmt.Errorf("expected decision array or null, got %s", tok.Kind())
	}

	count := 0
	for {
		if dec.PeekKind() == ']' {
			_, err := dec.ReadToken()
			return count, err
		}
		if err := ctx.Err(); err != nil {
			return count, fmt.Errorf("context canceled: %w", err)
		}
		if onDecision == nil {
			if err := dec.SkipValue(); err != nil {
				return count, err
			}
			count++
			continue
		}

		var d Decision
		if err := json.UnmarshalDecode(dec, &d); err != nil {
			return count, err
		}
		count++
		if err := onDecision(d); err != nil {
			return count, &callbackError{err: err}
		}
	}
}

func checkLimitAndEOF(dec *jsontext.Decoder, limited *io.LimitedReader, limit int64, decodeErr error) error {
	if decodeErr != nil {
		if cbErr, ok := errors.AsType[*callbackError](decodeErr); ok {
			return cbErr.err
		}
		if limited.N == 0 {
			return fmt.Errorf("response body exceeds %d bytes", limit)
		}
		return decodeErr
	}

	_, err := dec.ReadToken()
	if limited.N == 0 {
		return fmt.Errorf("response body exceeds %d bytes", limit)
	}
	if !errors.Is(err, io.EOF) {
		if err == nil {
			return errors.New("unexpected trailing tokens after JSON response")
		}
		return fmt.Errorf("read trailing token: %w", err)
	}
	return nil
}
