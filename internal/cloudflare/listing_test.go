package cloudflare_test

import (
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/webstudiobond/crowdsec-cloudflare-list-bouncer/internal/cloudflare"
)

func newEndlessPagesClient() (client *cloudflare.Client, calls *int) {
	counter := 0
	transport := roundTripFunc(func(_ *http.Request) (*http.Response, error) {
		counter++
		page := jsonResponse(http.StatusOK, itemsPage(fmt.Sprintf("cursor-endless-%d", counter), "203.0.113.40"))
		return &http.Response{StatusCode: page.status, Header: page.header, Body: io.NopCloser(strings.NewReader(page.body))}, nil
	})
	client = cloudflare.NewClient(testAuth, &http.Client{Transport: transport})
	client.SetBaseURL("https://api.example.com/v4/")

	return client, &counter
}

func TestFindItemByIP_ExactMatch(t *testing.T) {
	target := "192.0.2.4"
	client, transport := newScriptedClient(jsonResponse(http.StatusOK, itemsPage("", target)))
	accountID, listID := "acc-find-exact", "list-find-exact"

	item, found, err := client.FindItemByIP(t.Context(), accountID, listID, target)
	if err != nil {
		t.Fatalf("FindItemByIP() unexpected error: %v", err)
	}
	if !found || item.ID != pageItemID(0) || item.IP != target {
		t.Fatalf("FindItemByIP() = (%+v, %v), want the exact item", item, found)
	}

	listPath := "accounts/" + accountID + "/rules/lists/" + listID
	assertRequests(t, transport, "GET "+listPath+"/items?per_page=100&search="+target)
}

func TestFindItemByIP_PrefixNeighbourIsNotMatched(t *testing.T) {
	client, transport := newScriptedClient(jsonResponse(http.StatusOK, itemsPage("", "192.0.2.140", "192.0.2.141", "192.0.2.14/31")))

	item, found, err := client.FindItemByIP(t.Context(), "acc-find-prefix", "list-find-prefix", "192.0.2.14")
	if err != nil {
		t.Fatalf("FindItemByIP() unexpected error: %v", err)
	}
	if found {
		t.Fatalf("FindItemByIP() returned %q for a prefix-only neighbour, want not found", item.IP)
	}
	if item.ID != "" {
		t.Errorf("item.ID = %q, want empty", item.ID)
	}
	if got := len(transport.requests); got != 1 {
		t.Errorf("request count = %d, want 1", got)
	}
}

func TestFindItemByIP_Matching(t *testing.T) {
	tests := []struct {
		name      string
		target    string
		itemIP    string
		wantFound bool
	}{
		{
			name:      "ipv4 entry with an explicit host prefix suffix",
			target:    "192.0.2.15",
			itemIP:    "192.0.2.15/32",
			wantFound: true,
		},
		{
			name:      "ipv4 target given with a host prefix",
			target:    "192.0.2.16/32",
			itemIP:    "192.0.2.16",
			wantFound: true,
		},
		{
			name:      "ipv6 entry differing in hex case and zero compression",
			target:    "2001:db8:0:0::1",
			itemIP:    "2001:DB8::1/128",
			wantFound: true,
		},
		{
			name:      "ipv6 prefix entry",
			target:    "2001:db8:1234:5678::/64",
			itemIP:    "2001:db8:1234:5678::/64",
			wantFound: true,
		},
		{
			name:      "ipv4-mapped target",
			target:    "::ffff:192.0.2.17",
			itemIP:    "192.0.2.17",
			wantFound: true,
		},
		{
			name:      "prefix neighbour",
			target:    "192.0.2.24",
			itemIP:    "192.0.2.240",
			wantFound: false,
		},
		{
			name:      "cidr entry covering the target",
			target:    "192.0.2.34",
			itemIP:    "192.0.2.34/31",
			wantFound: false,
		},
		{
			name:      "wider ipv6 prefix covering the target",
			target:    "2001:db8::2",
			itemIP:    "2001:db8::/64",
			wantFound: false,
		},
		{
			name:      "unparseable entry",
			target:    "192.0.2.44",
			itemIP:    "not-an-ip",
			wantFound: false,
		},
		{
			name:      "different address",
			target:    "192.0.2.55",
			itemIP:    "192.0.2.56",
			wantFound: false,
		},
		{
			name:      "zoned entry is never trusted",
			target:    "2001:db8::3",
			itemIP:    "2001:db8::3%eth0",
			wantFound: false,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			client, _ := newScriptedClient(jsonResponse(http.StatusOK, itemsPage("", "192.0.2.99", tc.itemIP)))

			item, found, err := client.FindItemByIP(t.Context(), "acc-find-match", "list-find-match", tc.target)
			if err != nil {
				t.Fatalf("FindItemByIP() unexpected error: %v", err)
			}
			if found != tc.wantFound {
				t.Fatalf("found = %v, want %v for target %q against entry %q", found, tc.wantFound, tc.target, tc.itemIP)
			}
			if found && item.IP != tc.itemIP {
				t.Errorf("item.IP = %q, want %q", item.IP, tc.itemIP)
			}
		})
	}
}

func TestFindItemByIP_FollowsCursorsUntilMatch(t *testing.T) {
	target := "192.0.2.5"
	client, transport := newScriptedClient(
		jsonResponse(http.StatusOK, itemsPage("cursor-find-1", "192.0.2.50")),
		jsonResponse(http.StatusOK, itemsPage("cursor-find-2", target)),
	)

	item, found, err := client.FindItemByIP(t.Context(), "acc-find-pages", "list-find-pages", target)
	if err != nil {
		t.Fatalf("FindItemByIP() unexpected error: %v", err)
	}
	if !found || item.ID != pageItemID(0) {
		t.Fatalf("FindItemByIP() = (%+v, %v), want the item from the second page", item, found)
	}
	if got := len(transport.requests); got != 2 {
		t.Fatalf("request count = %d, want 2: the walk must stop at the match", got)
	}

	query := requestQuery(t, transport.requests[1].url)
	if query.Get("cursor") != "cursor-find-1" || query.Get("per_page") != "100" || query.Get("search") != target {
		t.Errorf("second page query = %q, want the cursor with the search parameters", query)
	}
}

func TestFindItemByIP_NotFoundAcrossPages(t *testing.T) {
	client, transport := newScriptedClient(
		jsonResponse(http.StatusOK, itemsPage("cursor-find-miss-1", "192.0.2.60")),
		jsonResponse(http.StatusOK, itemsPage("", "192.0.2.61")),
	)

	_, found, err := client.FindItemByIP(t.Context(), "acc-find-miss", "list-find-miss", "192.0.2.6")
	if err != nil {
		t.Fatalf("FindItemByIP() unexpected error: %v", err)
	}
	if found {
		t.Fatal("found = true, want false when no page holds the address")
	}
	if got := len(transport.requests); got != 2 {
		t.Errorf("request count = %d, want 2", got)
	}
}

func TestFindItemByIP_RepeatedCursor(t *testing.T) {
	client, transport := newScriptedClient(
		jsonResponse(http.StatusOK, itemsPage("cursor-find-loop", "192.0.2.70")),
		jsonResponse(http.StatusOK, itemsPage("cursor-find-loop", "192.0.2.71")),
	)

	_, _, err := client.FindItemByIP(t.Context(), "acc-find-loop", "list-find-loop", "192.0.2.7")
	if !errors.Is(err, cloudflare.ErrPagination) {
		t.Fatalf("FindItemByIP() error = %v, want ErrPagination", err)
	}
	if got := len(transport.requests); got != 2 {
		t.Errorf("request count = %d, want 2 before the loop is detected", got)
	}
}

func TestFindItemByIP_PageLimit(t *testing.T) {
	client, calls := newEndlessPagesClient()

	_, _, err := client.FindItemByIP(t.Context(), "acc-find-limit", "list-find-limit", "192.0.2.8")
	if !errors.Is(err, cloudflare.ErrPagination) || !strings.Contains(err.Error(), "exceeded 10 pages") {
		t.Fatalf("FindItemByIP() error = %v, want ErrPagination after the page budget", err)
	}
	if *calls != 10 {
		t.Errorf("request count = %d, want 10", *calls)
	}
}

func TestFindItemByIP_UnparseableTarget(t *testing.T) {
	tests := []struct {
		name   string
		target string
	}{
		{
			name:   "garbage",
			target: "not-an-ip",
		},
		{
			name:   "zoned ipv6 address",
			target: "2001:db8::1%eth0",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			client, transport := newScriptedClient()

			_, found, err := client.FindItemByIP(t.Context(), "acc-find-invalid", "list-find-invalid", tc.target)
			if err == nil || !strings.Contains(err.Error(), "unparseable ip address") {
				t.Fatalf("FindItemByIP() error = %v, want an unparseable target error", err)
			}
			if found {
				t.Errorf("found = true for target %q, want not found", tc.target)
			}
			if got := len(transport.requests); got != 0 {
				t.Errorf("request count = %d, want 0", got)
			}
		})
	}
}

func TestFindItemByIP_ExpiredCursorRestarts(t *testing.T) {
	target := "192.0.2.9"
	client, transport := newScriptedClient(
		jsonResponse(http.StatusOK, itemsPage("cursor-find-restart-1", "192.0.2.90")),
		jsonResponse(http.StatusBadRequest, apiErrorBody(cloudflare.CodeExpiredCursor, "cursor expired")),
		jsonResponse(http.StatusOK, itemsPage("cursor-find-restart-1", "192.0.2.90")),
		jsonResponse(http.StatusOK, itemsPage("", target)),
	)

	item, found, err := client.FindItemByIP(t.Context(), "acc-find-restart", "list-find-restart", target)
	if err != nil {
		t.Fatalf("FindItemByIP() unexpected error: %v", err)
	}
	if !found || item.ID != pageItemID(0) {
		t.Fatalf("FindItemByIP() = (%+v, %v), want the item found after the restart", item, found)
	}
	if got := len(transport.requests); got != 4 {
		t.Fatalf("request count = %d, want 4", got)
	}
	if _, hasCursor := requestQuery(t, transport.requests[2].url)["cursor"]; hasCursor {
		t.Errorf("request after the restart = %q, want it to start from the first page", transport.requests[2].url)
	}
}

func TestFindItemByIP_ExpiredCursorRestartsExhausted(t *testing.T) {
	client, transport := newScriptedClient(jsonResponse(http.StatusOK, itemsPage("cursor-find-stale", "192.0.2.80")))
	transport.fallback = jsonResponse(http.StatusBadRequest, apiErrorBody(cloudflare.CodeExpiredCursor, "cursor expired"))

	_, _, err := client.FindItemByIP(t.Context(), "acc-find-stale", "list-find-stale", "192.0.2.18")
	if err == nil {
		t.Fatal("FindItemByIP() expected error, got nil")
	}
	if errors.Is(err, cloudflare.ErrPagination) {
		t.Errorf("error = %v, want the expired cursor error rather than ErrPagination", err)
	}

	var responseErr *cloudflare.ResponseError
	if !errors.As(err, &responseErr) || !responseErr.HasCode(cloudflare.CodeExpiredCursor) {
		t.Errorf("error = %v, want code %d in the chain", err, cloudflare.CodeExpiredCursor)
	}
	if got := len(transport.requests); got != 5 {
		t.Errorf("request count = %d, want the initial pass plus 3 restarts", got)
	}
}

func TestFindItemByIP_CursorRejectionWithoutCodeRestarts(t *testing.T) {
	tests := []struct {
		name      string
		rejection scriptedResponse
	}{
		{
			name:      "structured error message without the code",
			rejection: jsonResponse(http.StatusBadRequest, apiErrorBody(1000, "Invalid cursor supplied")),
		},
		{
			name:      "plain text body mentioning the cursor",
			rejection: jsonResponse(http.StatusBadRequest, "cursor has expired"),
		},
		{
			name:      "documented code with an unrelated message",
			rejection: jsonResponse(http.StatusBadRequest, apiErrorBody(cloudflare.CodeExpiredCursor, "stale page token")),
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			client, transport := newScriptedClient(tc.rejection, jsonResponse(http.StatusOK, itemsPage("", "192.0.2.48")))

			_, found, err := client.FindItemByIP(t.Context(), "acc-find-codeless", "list-find-codeless", "192.0.2.48")
			if err != nil {
				t.Fatalf("FindItemByIP() unexpected error: %v", err)
			}
			if !found {
				t.Fatal("found = false, want the item from the restarted pass")
			}
			if got := len(transport.requests); got != 2 {
				t.Errorf("request count = %d, want 2", got)
			}
		})
	}
}

func TestListItems_AccumulatesPages(t *testing.T) {
	client, transport := newScriptedClient(
		jsonResponse(http.StatusOK, itemsPage("cursor-list-1", "198.51.100.1", "198.51.100.2")),
		jsonResponse(http.StatusOK, itemsPage("", "198.51.100.3")),
	)
	accountID, listID := "acc-list-pages", "list-list-pages"

	items, err := client.ListItems(t.Context(), accountID, listID)
	if err != nil {
		t.Fatalf("ListItems() unexpected error: %v", err)
	}
	if len(items) != 3 || items[0].IP != "198.51.100.1" || items[1].IP != "198.51.100.2" || items[2].IP != "198.51.100.3" {
		t.Fatalf("ListItems() = %+v, want three items in page order", items)
	}

	listPath := "accounts/" + accountID + "/rules/lists/" + listID
	assertRequests(t, transport, "GET "+listPath+"/items?per_page=500", "GET "+listPath+"/items?cursor=cursor-list-1&per_page=500")
}

func TestListItems_EmptyList(t *testing.T) {
	tests := []struct {
		name string
		body string
	}{
		{name: "empty array result", body: successBody("[]")},
		{name: "null result", body: successBody("null")},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			client, transport := newScriptedClient(jsonResponse(http.StatusOK, tc.body))

			items, err := client.ListItems(t.Context(), "acc-list-empty", "list-list-empty")
			if err != nil {
				t.Fatalf("ListItems() unexpected error: %v", err)
			}
			if len(items) != 0 {
				t.Errorf("ListItems() = %+v, want no items", items)
			}
			if got := len(transport.requests); got != 1 {
				t.Errorf("request count = %d, want 1", got)
			}
		})
	}
}

func TestListItems_RepeatedCursor(t *testing.T) {
	client, transport := newScriptedClient(
		jsonResponse(http.StatusOK, itemsPage("cursor-list-loop", "198.51.100.10")),
		jsonResponse(http.StatusOK, itemsPage("cursor-list-loop", "198.51.100.11")),
	)

	_, err := client.ListItems(t.Context(), "acc-list-loop", "list-list-loop")
	if !errors.Is(err, cloudflare.ErrPagination) || !strings.Contains(err.Error(), "cursor-list-loop") {
		t.Fatalf("ListItems() error = %v, want ErrPagination naming the repeated cursor", err)
	}
	if got := len(transport.requests); got != 2 {
		t.Errorf("request count = %d, want 2", got)
	}
}

func TestListItems_PageLimit(t *testing.T) {
	client, calls := newEndlessPagesClient()

	_, err := client.ListItems(t.Context(), "acc-list-limit", "list-list-limit")
	if !errors.Is(err, cloudflare.ErrPagination) || !strings.Contains(err.Error(), "exceeded 2000 pages") {
		t.Fatalf("ListItems() error = %v, want ErrPagination after the page budget", err)
	}
	if *calls != 2000 {
		t.Errorf("request count = %d, want 2000", *calls)
	}
}

func TestListItems_ExpiredCursorRestarts(t *testing.T) {
	client, transport := newScriptedClient(
		jsonResponse(http.StatusOK, itemsPage("cursor-list-restart-1", "203.0.113.1")),
		jsonResponse(http.StatusBadRequest, apiErrorBody(cloudflare.CodeExpiredCursor, "cursor expired")),
		jsonResponse(http.StatusOK, itemsPage("cursor-list-restart-1", "203.0.113.1")),
		jsonResponse(http.StatusOK, itemsPage("cursor-list-restart-2", "203.0.113.2")),
		jsonResponse(http.StatusOK, itemsPage("", "203.0.113.3")),
	)

	items, err := client.ListItems(t.Context(), "acc-list-restart", "list-list-restart")
	if err != nil {
		t.Fatalf("ListItems() unexpected error: %v", err)
	}
	if len(items) != 3 {
		t.Fatalf("ListItems() returned %d items, want 3 without duplicates from the discarded pass", len(items))
	}
	for i, want := range []string{"203.0.113.1", "203.0.113.2", "203.0.113.3"} {
		if items[i].IP != want {
			t.Errorf("items[%d].IP = %q, want %q", i, items[i].IP, want)
		}
	}
	if got := len(transport.requests); got != 5 {
		t.Errorf("request count = %d, want 5", got)
	}
	if _, hasCursor := requestQuery(t, transport.requests[2].url)["cursor"]; hasCursor {
		t.Errorf("request after the restart = %q, want it to start from the first page", transport.requests[2].url)
	}
}

func TestListItems_ExpiredCursorRestartsExhausted(t *testing.T) {
	client, transport := newScriptedClient()
	transport.fallback = jsonResponse(http.StatusBadRequest, apiErrorBody(cloudflare.CodeExpiredCursor, "cursor expired"))

	_, err := client.ListItems(t.Context(), "acc-list-stale", "list-list-stale")
	if err == nil || errors.Is(err, cloudflare.ErrPagination) {
		t.Fatalf("ListItems() error = %v, want the expired cursor error", err)
	}
	if got := len(transport.requests); got != 4 {
		t.Errorf("request count = %d, want the initial pass plus 3 restarts", got)
	}
}

func TestListItems_TransportError(t *testing.T) {
	client, _ := newScriptedClient(scriptedResponse{err: errors.New("connection reset by peer")})

	_, err := client.ListItems(t.Context(), "acc-list-transport", "list-list-transport")
	if err == nil || !strings.Contains(err.Error(), "list items") {
		t.Fatalf("ListItems() error = %v, want a wrapped transport failure", err)
	}
}

func TestListItemsFunc_StreamingResetAndCallbacks(t *testing.T) {
	t.Run("resets state on expired cursor restart", func(t *testing.T) {
		client, _ := newScriptedClient(
			jsonResponse(http.StatusOK, itemsPage("cur-s-1", "198.51.100.31")),
			jsonResponse(http.StatusBadRequest, apiErrorBody(cloudflare.CodeExpiredCursor, "cursor expired")),
			jsonResponse(http.StatusOK, itemsPage("cur-s-2", "198.51.100.32")),
			jsonResponse(http.StatusOK, itemsPage("", "198.51.100.33")),
		)

		resets := 0
		var collected []string
		err := client.ListItemsFunc(
			t.Context(),
			"acc-stream-reset",
			"list-stream-reset",
			func() {
				resets++
				collected = nil
			},
			func(item cloudflare.ListItem) error {
				collected = append(collected, item.IP)
				return nil
			},
		)
		if err != nil {
			t.Fatalf("ListItemsFunc() unexpected error: %v", err)
		}
		if resets != 2 || len(collected) != 2 || collected[0] != "198.51.100.32" || collected[1] != "198.51.100.33" {
			t.Fatalf("resets=%d collected=%v, want 2 and [198.51.100.32 198.51.100.33]", resets, collected)
		}
	})

	t.Run("onItem error aborts immediately without restarting", func(t *testing.T) {
		client, transport := newScriptedClient(
			jsonResponse(http.StatusOK, itemsPage("cur-abort-1", "198.51.100.41")),
		)
		stopErr := errors.New("stop streaming")
		err := client.ListItemsFunc(t.Context(), "acc-stream-abort", "list-stream-abort", nil, func(cloudflare.ListItem) error {
			return stopErr
		})
		if !errors.Is(err, stopErr) || len(transport.requests) != 1 {
			t.Fatalf("err=%v requests=%d, want stopErr and 1", err, len(transport.requests))
		}
	})

	t.Run("nil callbacks succeed", func(t *testing.T) {
		client, _ := newScriptedClient(jsonResponse(http.StatusOK, itemsPage("", "198.51.100.51")))
		if err := client.ListItemsFunc(t.Context(), "acc-stream-nil", "list-stream-nil", nil, nil); err != nil {
			t.Fatalf("ListItemsFunc() unexpected error: %v", err)
		}
	})

	t.Run("invalid identifiers rejected before HTTP call", func(t *testing.T) {
		client, transport := newScriptedClient()
		if _, err := client.ListItems(t.Context(), "acc-bad/id", "list-ok"); err == nil {
			t.Fatal("expected error for invalid account id in ListItems")
		}
		if _, _, err := client.FindItemByIP(t.Context(), "acc-ok", "../list", "192.0.2.50"); err == nil {
			t.Fatal("expected error for invalid list id in FindItemByIP")
		}
		if len(transport.requests) != 0 {
			t.Fatalf("request count = %d, want 0", len(transport.requests))
		}
	})
}
