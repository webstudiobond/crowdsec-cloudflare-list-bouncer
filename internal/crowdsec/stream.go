package crowdsec

import (
	"context"
	"encoding/json/jsontext"
	"fmt"
	"io"
	"net/url"
)

// StreamResponse encapsulates additions and deletions returned by the decisions stream.
type StreamResponse struct {
	New     []Decision `json:"new"`
	Deleted []Decision `json:"deleted"`
}

// StreamStats summarizes how many decisions were processed during a stream poll.
type StreamStats struct {
	NewCount     int
	DeletedCount int
}

// StreamDecisionsFunc streams additions and deletions from LAPI without materializing
// full decision slices in memory. Nil callbacks skip their corresponding arrays.
func (c *Client) StreamDecisionsFunc(
	ctx context.Context,
	startup bool,
	onNew, onDeleted func(Decision) error,
) (StreamStats, error) {
	query := make(url.Values)
	if startup {
		query.Set("startup", "true")
	}
	if c.originsParam != "" {
		query.Set("origins", c.originsParam)
	}

	endpoint, err := c.buildEndpoint(streamEndpointPath, query)
	if err != nil {
		return StreamStats{}, fmt.Errorf("stream decisions: %w", err)
	}

	var stats StreamStats
	err = c.doGet(ctx, endpoint, defaultMaxAttempts, func(r io.Reader) error {
		var decodeErr error
		stats, decodeErr = decodeStreamResponse(ctx, r, c.maxResponseBodyBytes, onNew, onDeleted)
		return decodeErr
	})
	if err != nil {
		return stats, fmt.Errorf("stream decisions: %w", err)
	}
	return stats, nil
}

// StreamDecisions fetches active or delta decisions from the LAPI stream endpoint
// with automated backoff retries.
func (c *Client) StreamDecisions(ctx context.Context, startup bool) (StreamResponse, error) {
	var result StreamResponse
	_, err := c.StreamDecisionsFunc(
		ctx,
		startup,
		func(d Decision) error {
			result.New = append(result.New, d)
			return nil
		},
		func(d Decision) error {
			result.Deleted = append(result.Deleted, d)
			return nil
		},
	)
	if err != nil {
		return StreamResponse{}, err
	}
	return result, nil
}

func decodeStreamResponse(
	ctx context.Context,
	r io.Reader,
	limit int64,
	onNew, onDeleted func(Decision) error,
) (StreamStats, error) {
	limited := &io.LimitedReader{R: r, N: limit + 1}
	dec := jsontext.NewDecoder(limited)

	tok, err := dec.ReadToken()
	if err != nil {
		return StreamStats{}, checkLimitAndEOF(dec, limited, limit, fmt.Errorf("read stream root token: %w", err))
	}
	if tok.Kind() == 'n' {
		return StreamStats{}, checkLimitAndEOF(dec, limited, limit, nil)
	}
	if tok.Kind() != '{' {
		return StreamStats{}, checkLimitAndEOF(dec, limited, limit, fmt.Errorf("expected stream object or null, got %s", tok.Kind()))
	}

	var stats StreamStats
	for {
		if dec.PeekKind() == '}' {
			_, err := dec.ReadToken()
			return stats, checkLimitAndEOF(dec, limited, limit, err)
		}

		keyTok, keyErr := dec.ReadToken()
		if keyErr != nil {
			return stats, checkLimitAndEOF(dec, limited, limit, keyErr)
		}

		var count int
		var fieldErr error
		switch keyTok.String() {
		case "new":
			count, fieldErr = decodeDecisionArray(ctx, dec, onNew)
			stats.NewCount += count
		case "deleted":
			count, fieldErr = decodeDecisionArray(ctx, dec, onDeleted)
			stats.DeletedCount += count
		default:
			fieldErr = dec.SkipValue()
		}
		if fieldErr != nil {
			return stats, checkLimitAndEOF(dec, limited, limit, fieldErr)
		}
	}
}
