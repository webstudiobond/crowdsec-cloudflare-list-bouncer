package cloudflare

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"time"

	"github.com/webstudiobond/crowdsec-cloudflare-list-bouncer/internal/httputil"
	"github.com/webstudiobond/crowdsec-cloudflare-list-bouncer/internal/retry"
)

const (
	operationPollInterval = 500 * time.Millisecond
	operationTimeout      = 60 * time.Second
)

const (
	operationCompleted = "completed"
	operationFailed    = "failed"
)

// OperationResult identifies the asynchronous bulk operation started by a list mutation.
type OperationResult struct {
	OperationID string `json:"operation_id"`
}

// BulkOperation reports the current state of an asynchronous bulk operation.
type BulkOperation struct {
	ID     string `json:"id"`
	Status string `json:"status"`
	Error  string `json:"error"`
}

func (c *Client) waitForOperation(ctx context.Context, accountID, operationID string) error {
	waitCtx, cancel := context.WithTimeout(ctx, operationTimeout)
	defer cancel()

	lastStatus := ""
	for {
		operation, err := c.fetchOperation(waitCtx, accountID, operationID)
		if err != nil {
			return waitFailure(ctx, err, operationID, lastStatus)
		}
		lastStatus = operation.Status

		switch operation.Status {
		case operationCompleted:
			return nil
		case operationFailed:
			return fmt.Errorf("%w: operation %s: %s", ErrOperationFailed, operationID, operationError(operation))
		}

		if !retry.Sleep(waitCtx, operationPollInterval) {
			return waitFailure(ctx, waitCtx.Err(), operationID, lastStatus)
		}
	}
}

func (c *Client) fetchOperation(ctx context.Context, accountID, operationID string) (BulkOperation, error) {
	var envelope APIResponse[BulkOperation]
	err := doWithRetry(ctx, c, http.MethodGet, listsPath(accountID, "bulk_operations", operationID), nil, &envelope)
	return envelope.Result, err
}

func waitFailure(ctx context.Context, err error, operationID, lastStatus string) error {
	if ctx.Err() == nil && errors.Is(err, context.DeadlineExceeded) {
		return fmt.Errorf("%w: operation %s did not reach a terminal status within %s (last status %q): %w",
			ErrOperationTimeout, operationID, operationTimeout, lastStatus, err)
	}
	return fmt.Errorf("wait for bulk operation %s: %w", operationID, err)
}

func operationError(operation BulkOperation) string {
	if operation.Error == "" {
		return "no error details reported"
	}
	return httputil.TruncateText(operation.Error, maxErrorBodyBytes)
}
