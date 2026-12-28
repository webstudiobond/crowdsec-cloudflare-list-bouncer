package cloudflare_test

import (
	"errors"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/webstudiobond/crowdsec-cloudflare-list-bouncer/internal/cloudflare"
)

func TestAddItems_SingleBatchWaitsForOperation(t *testing.T) {
	client, transport := newScriptedClient(
		jsonResponse(http.StatusOK, operationAccepted("op-items-single")),
		jsonResponse(http.StatusOK, operationResult("op-items-single", "completed", "")),
	)
	accountID, listID := "acc-items-single", "list-items-single"

	err := client.AddItems(t.Context(), accountID, listID, []cloudflare.ItemPayload{{IP: "192.0.2.1", Comment: "crowdsec:test"}})
	if err != nil {
		t.Fatalf("AddItems() unexpected error: %v", err)
	}

	listPath := "accounts/" + accountID + "/rules/lists/" + listID
	operationsPath := "accounts/" + accountID + "/rules/lists/bulk_operations"
	assertRequests(t, transport, "POST "+listPath+"/items", "GET "+operationsPath+"/op-items-single")
	wantBody := `[{"ip":"192.0.2.1","comment":"crowdsec:test"}]`
	if got := transport.requests[0].body; got != wantBody {
		t.Errorf("request body = %q, want %q", got, wantBody)
	}
}

func TestAddItems_MultipleBatchesWaitBetweenOperations(t *testing.T) {
	client, transport := newScriptedClient(
		jsonResponse(http.StatusOK, operationAccepted("op-items-first")),
		jsonResponse(http.StatusOK, operationResult("op-items-first", "completed", "")),
		jsonResponse(http.StatusOK, operationAccepted("op-items-second")),
		jsonResponse(http.StatusOK, operationResult("op-items-second", "completed", "")),
	)
	accountID, listID := "acc-items-batches", "list-items-batches"

	items := make([]cloudflare.ItemPayload, 0, 1005)
	for i := range 1005 {
		items = append(items, cloudflare.ItemPayload{IP: fmt.Sprintf("192.0.2.%d", i%250+1), Comment: "crowdsec:test"})
	}

	if err := client.AddItems(t.Context(), accountID, listID, items); err != nil {
		t.Fatalf("AddItems() unexpected error: %v", err)
	}

	listPath := "accounts/" + accountID + "/rules/lists/" + listID
	operationsPath := "accounts/" + accountID + "/rules/lists/bulk_operations"
	assertRequests(t, transport,
		"POST "+listPath+"/items",
		"GET "+operationsPath+"/op-items-first",
		"POST "+listPath+"/items",
		"GET "+operationsPath+"/op-items-second",
	)
	if got := strings.Count(transport.requests[0].body, `{"ip"`); got != 1000 {
		t.Errorf("first batch carries %d items, want 1000", got)
	}
	if got := strings.Count(transport.requests[2].body, `{"ip"`); got != 5 {
		t.Errorf("second batch carries %d items, want 5", got)
	}
}

func TestAddItems_Empty(t *testing.T) {
	client, transport := newScriptedClient()

	if err := client.AddItems(t.Context(), "acc-items-empty", "list-items-empty", nil); err != nil {
		t.Fatalf("AddItems() unexpected error: %v", err)
	}
	if got := len(transport.requests); got != 0 {
		t.Errorf("request count = %d, want 0", got)
	}
}

func TestAddItems_WithoutOperationIDSkipsWait(t *testing.T) {
	client, transport := newScriptedClient(jsonResponse(http.StatusOK, successBody("null")))

	if err := client.AddItems(t.Context(), "acc-items-noop", "list-items-noop", []cloudflare.ItemPayload{{IP: "192.0.2.11"}}); err != nil {
		t.Fatalf("AddItems() unexpected error: %v", err)
	}
	assertRequests(t, transport, "POST accounts/acc-items-noop/rules/lists/list-items-noop/items")
}

func TestAddItems_Rejected(t *testing.T) {
	client, _ := newScriptedClient(jsonResponse(http.StatusBadRequest, apiErrorBody(4000, "bad request")))

	err := client.AddItems(t.Context(), "acc-items-rejected", "list-items-rejected", []cloudflare.ItemPayload{{IP: "192.0.2.12"}})
	if err == nil {
		t.Fatal("AddItems() expected error, got nil")
	}
	if !strings.Contains(err.Error(), "add items batch [0:1]") {
		t.Errorf("error = %q, want the batch context", err)
	}

	var responseErr *cloudflare.ResponseError
	if !errors.As(err, &responseErr) || !responseErr.HasCode(4000) {
		t.Errorf("error = %v, want code 4000 in the chain", err)
	}
}

func TestAddItems_SecondBatchFails(t *testing.T) {
	client, transport := newScriptedClient(
		jsonResponse(http.StatusOK, operationAccepted("op-items-partial")),
		jsonResponse(http.StatusOK, operationResult("op-items-partial", "completed", "")),
		jsonResponse(http.StatusBadRequest, apiErrorBody(4000, "bad request")),
	)

	items := make([]cloudflare.ItemPayload, 0, 1001)
	for i := range 1001 {
		items = append(items, cloudflare.ItemPayload{IP: fmt.Sprintf("192.0.2.%d", i%250+1)})
	}

	err := client.AddItems(t.Context(), "acc-items-partial", "list-items-partial", items)
	if err == nil || !strings.Contains(err.Error(), "add items batch [1000:1001]") {
		t.Fatalf("AddItems() error = %v, want the second batch context", err)
	}
	if got := len(transport.requests); got != 3 {
		t.Errorf("request count = %d, want 3", got)
	}
}

func TestDeleteItems_DeduplicatesAndTrimsIDs(t *testing.T) {
	client, transport := newScriptedClient(
		jsonResponse(http.StatusOK, operationAccepted("op-delete-dedupe")),
		jsonResponse(http.StatusOK, operationResult("op-delete-dedupe", "completed", "")),
	)

	itemIDs := []string{"item-a", "", "item-a", "  item-b  ", " ", "item-b"}
	if err := client.DeleteItems(t.Context(), "acc-delete-dedupe", "list-delete-dedupe", itemIDs); err != nil {
		t.Fatalf("DeleteItems() unexpected error: %v", err)
	}

	listPath := "accounts/acc-delete-dedupe/rules/lists/list-delete-dedupe"
	assertRequests(t, transport, "DELETE "+listPath+"/items", "GET accounts/acc-delete-dedupe/rules/lists/bulk_operations/op-delete-dedupe")
	wantBody := `{"items":[{"id":"item-a"},{"id":"item-b"}]}`
	if got := transport.requests[0].body; got != wantBody {
		t.Errorf("request body = %q, want %q", got, wantBody)
	}
}

func TestDeleteItems_OnlyBlankIDs(t *testing.T) {
	client, transport := newScriptedClient()

	if err := client.DeleteItems(t.Context(), "acc-delete-blank", "list-delete-blank", []string{"", "  ", ""}); err != nil {
		t.Fatalf("DeleteItems() unexpected error: %v", err)
	}
	if got := len(transport.requests); got != 0 {
		t.Errorf("request count = %d, want 0", got)
	}
}

func TestDeleteItems_MultipleBatchesWaitBetweenOperations(t *testing.T) {
	client, transport := newScriptedClient(
		jsonResponse(http.StatusOK, operationAccepted("op-delete-first")),
		jsonResponse(http.StatusOK, operationResult("op-delete-first", "completed", "")),
		jsonResponse(http.StatusOK, operationAccepted("op-delete-second")),
		jsonResponse(http.StatusOK, operationResult("op-delete-second", "completed", "")),
	)

	itemIDs := uniqueIDs("item-delete-", 1005)
	if err := client.DeleteItems(t.Context(), "acc-delete-batches", "list-delete-batches", itemIDs); err != nil {
		t.Fatalf("DeleteItems() unexpected error: %v", err)
	}

	listPath := "accounts/acc-delete-batches/rules/lists/list-delete-batches"
	operationsPath := "accounts/acc-delete-batches/rules/lists/bulk_operations"
	assertRequests(t, transport,
		"DELETE "+listPath+"/items",
		"GET "+operationsPath+"/op-delete-first",
		"DELETE "+listPath+"/items",
		"GET "+operationsPath+"/op-delete-second",
	)
	if got := strings.Count(transport.requests[0].body, `{"id"`); got != 1000 {
		t.Errorf("first batch carries %d items, want 1000", got)
	}
	if got := strings.Count(transport.requests[2].body, `{"id"`); got != 5 {
		t.Errorf("second batch carries %d items, want 5", got)
	}
}

func TestDeleteItems_Rejected(t *testing.T) {
	client, _ := newScriptedClient(jsonResponse(http.StatusBadRequest, apiErrorBody(4001, "delete failure")))

	err := client.DeleteItems(t.Context(), "acc-delete-rejected", "list-delete-rejected", []string{"item-rejected"})
	if err == nil || !strings.Contains(err.Error(), "delete items batch [0:1]") {
		t.Fatalf("DeleteItems() error = %v, want the batch context", err)
	}

	var responseErr *cloudflare.ResponseError
	if !errors.As(err, &responseErr) || !responseErr.HasCode(4001) {
		t.Errorf("error = %v, want code 4001 in the chain", err)
	}
}

func TestDeleteItems_WaitsBeforeReportingSuccess(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		client, transport := newScriptedClient(
			jsonResponse(http.StatusOK, operationAccepted("op-delete-wait")),
			jsonResponse(http.StatusOK, operationResult("op-delete-wait", "pending", "")),
			jsonResponse(http.StatusOK, operationResult("op-delete-wait", "completed", "")),
		)

		start := time.Now()
		if err := client.DeleteItems(t.Context(), "acc-delete-wait", "list-delete-wait", []string{"item-waited"}); err != nil {
			t.Fatalf("DeleteItems() unexpected error: %v", err)
		}
		if elapsed := time.Since(start); elapsed != 500*time.Millisecond {
			t.Errorf("elapsed = %v, want one poll interval", elapsed)
		}
		if got := len(transport.requests); got != 3 {
			t.Errorf("request count = %d, want 3", got)
		}
	})
}

func TestMutateItems_InvalidIdentifiers(t *testing.T) {
	t.Run("add rejects bad target identifiers", func(t *testing.T) {
		client, transport := newScriptedClient()
		err := client.AddItems(t.Context(), "acc/bad", "list-mut-1", []cloudflare.ItemPayload{{IP: "192.0.2.150"}})
		if err == nil || !strings.Contains(err.Error(), "invalid cloudflare") {
			t.Fatalf("AddItems() error = %v, want invalid identifier error", err)
		}
		if len(transport.requests) != 0 {
			t.Fatalf("request count = %d, want 0", len(transport.requests))
		}
	})

	t.Run("delete rejects bad target identifiers", func(t *testing.T) {
		client, transport := newScriptedClient()
		err := client.DeleteItems(t.Context(), "acc-mut-2", "../list", []string{"item-1"})
		if err == nil || !strings.Contains(err.Error(), "invalid cloudflare") {
			t.Fatalf("DeleteItems() error = %v, want invalid identifier error", err)
		}
		if len(transport.requests) != 0 {
			t.Fatalf("request count = %d, want 0", len(transport.requests))
		}
	})

	t.Run("hostile operation id rejected without polling", func(t *testing.T) {
		cases := []string{"..", "../other", "op/bad"}
		for _, opID := range cases {
			t.Run(opID, func(t *testing.T) {
				client, transport := newScriptedClient(jsonResponse(http.StatusOK, operationAccepted(opID)))
				err := client.AddItems(t.Context(), "acc-mut-op", "list-mut-op", []cloudflare.ItemPayload{{IP: "192.0.2.151"}})
				if err == nil || !strings.Contains(err.Error(), "invalid cloudflare operation id") {
					t.Fatalf("AddItems() error = %v, want invalid operation id error", err)
				}
				if got := len(transport.requests); got != 1 {
					t.Fatalf("request count = %d, want 1 without GET poll", got)
				}
			})
		}
	})
}
