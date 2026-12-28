package cloudflare

import (
	"context"
	"encoding/json/v2"
	"fmt"
	"net/http"
	"strings"
)

const defaultBatchSize = 1000

func defaultJSONMarshal(v any) ([]byte, error) {
	return json.Marshal(v)
}

var jsonMarshal = defaultJSONMarshal

// ItemPayload represents a new IP entry to be inserted into a Cloudflare list.
type ItemPayload struct {
	IP      string `json:"ip"`
	Comment string `json:"comment"`
}

// DeleteItemEntry represents an item identifier scheduled for removal.
type DeleteItemEntry struct {
	ID string `json:"id"`
}

// DeleteItemsPayload encapsulates the collection of item identifiers to delete.
type DeleteItemsPayload struct {
	Items []DeleteItemEntry `json:"items"`
}

// AddItems uploads items in batches and waits for each bulk operation so
// consecutive writes do not hit Cloudflare's one-pending-operation lock.
func (c *Client) AddItems(ctx context.Context, accountID, listID string, items []ItemPayload) error {
	if len(items) == 0 {
		return nil
	}

	for start := 0; start < len(items); start += defaultBatchSize {
		end := min(start+defaultBatchSize, len(items))
		if err := c.mutateItems(ctx, http.MethodPost, "add", accountID, listID, items[start:end]); err != nil {
			return fmt.Errorf("add items batch [%d:%d]: %w", start, end, err)
		}
	}

	return nil
}

// DeleteItems removes UUIDs in batches after dropping blanks and duplicates,
// since a single duplicate causes Cloudflare to reject the whole request.
func (c *Client) DeleteItems(ctx context.Context, accountID, listID string, itemIDs []string) error {
	uniqueIDs := dedupeItemIDs(itemIDs)
	if len(uniqueIDs) == 0 {
		return nil
	}

	for start := 0; start < len(uniqueIDs); start += defaultBatchSize {
		end := min(start+defaultBatchSize, len(uniqueIDs))
		if err := c.mutateItems(ctx, http.MethodDelete, "delete", accountID, listID, deletePayload(uniqueIDs[start:end])); err != nil {
			return fmt.Errorf("delete items batch [%d:%d]: %w", start, end, err)
		}
	}

	return nil
}

func (c *Client) mutateItems(ctx context.Context, method, action, accountID, listID string, payload any) error {
	if err := validateListTarget(accountID, listID); err != nil {
		return err
	}

	payloadBytes, err := jsonMarshal(payload)
	if err != nil {
		return fmt.Errorf("marshal %s items payload: %w", action, err)
	}

	var envelope APIResponse[OperationResult]
	if err := doWithRetry(ctx, c, method, listsPath(accountID, listID, "items"), payloadBytes, &envelope); err != nil {
		return err
	}
	if envelope.Result.OperationID == "" {
		return nil
	}
	if err := validateIdentifier("operation id", envelope.Result.OperationID); err != nil {
		return err
	}
	return c.waitForOperation(ctx, accountID, envelope.Result.OperationID)
}

func deletePayload(itemIDs []string) DeleteItemsPayload {
	entries := make([]DeleteItemEntry, 0, len(itemIDs))
	for _, itemID := range itemIDs {
		entries = append(entries, DeleteItemEntry{ID: itemID})
	}
	return DeleteItemsPayload{Items: entries}
}

func dedupeItemIDs(itemIDs []string) []string {
	seen := make(map[string]struct{}, len(itemIDs))
	unique := make([]string, 0, len(itemIDs))
	for _, itemID := range itemIDs {
		trimmed := strings.TrimSpace(itemID)
		if trimmed == "" {
			continue
		}
		if _, exists := seen[trimmed]; exists {
			continue
		}
		seen[trimmed] = struct{}{}
		unique = append(unique, trimmed)
	}
	return unique
}
