package cloudflare

import (
	"context"
	"fmt"
	"maps"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"

	"github.com/webstudiobond/crowdsec-cloudflare-list-bouncer/internal/netutil"
)

const (
	listPageSize      = 500
	searchPageSize    = 100
	maxSearchPages    = 10
	maxListPages      = 2000
	maxCursorRestarts = 3
)

// ListItem represents an IP entry retrieved from a Cloudflare IP List.
type ListItem struct {
	ID      string `json:"id"`
	IP      string `json:"ip"`
	Comment string `json:"comment"`
}

// ListItemsFunc streams every item of a Cloudflare list page by page, calling
// onReset before each pass (including expired-cursor restarts) and onItem per entry.
func (c *Client) ListItemsFunc(ctx context.Context, accountID, listID string, onReset func(), onItem func(ListItem) error) error {
	err := withCursorRestarts(ctx, func() error {
		if onReset != nil {
			onReset()
		}
		return c.walkItemPages(ctx, accountID, listID, pageParams("", listPageSize), maxListPages, func(page []ListItem) (bool, error) {
			if onItem == nil {
				return false, nil
			}
			for _, item := range page {
				if err := onItem(item); err != nil {
					return false, err
				}
			}
			return false, nil
		})
	})
	if err != nil {
		return fmt.Errorf("list items: %w", err)
	}
	return nil
}

// ListItems retrieves every item of a Cloudflare list, following cursor
// pagination to its end and restarting the pass when Cloudflare expires a cursor.
func (c *Client) ListItems(ctx context.Context, accountID, listID string) ([]ListItem, error) {
	var items []ListItem
	err := c.ListItemsFunc(
		ctx,
		accountID,
		listID,
		func() { items = nil },
		func(item ListItem) error {
			items = append(items, item)
			return nil
		},
	)
	if err != nil {
		return nil, err
	}
	return items, nil
}

// FindItemByIP returns the item matching ip exactly via netip, preventing
// Cloudflare's prefix search from deleting a neighbouring address.
func (c *Client) FindItemByIP(ctx context.Context, accountID, listID, ip string) (ListItem, bool, error) {
	target, ok := netutil.ParseCanonicalPrefix(ip)
	if !ok {
		return ListItem{}, false, fmt.Errorf("search item by ip %q: unparseable ip address", ip)
	}

	var match ListItem
	var found bool
	err := withCursorRestarts(ctx, func() error {
		match, found = ListItem{}, false
		return c.walkItemPages(ctx, accountID, listID, pageParams(searchTerm(target), searchPageSize), maxSearchPages, func(page []ListItem) (bool, error) {
			for _, item := range page {
				if candidate, valid := netutil.ParseCanonicalPrefix(item.IP); valid && candidate == target {
					match, found = item, true
					return true, nil
				}
			}
			return false, nil
		})
	})
	if err != nil {
		return ListItem{}, false, fmt.Errorf("search item by ip %q: %w", ip, err)
	}

	return match, found, nil
}

func (c *Client) walkItemPages(ctx context.Context, accountID, listID string, params url.Values, maxPages int, visit func([]ListItem) (bool, error)) error {
	if err := validateListTarget(accountID, listID); err != nil {
		return err
	}

	itemsPath := listsPath(accountID, listID, "items")
	query := make(url.Values, len(params)+1)
	maps.Copy(query, params)

	seen := make(map[string]struct{})
	cursor := ""

	for range maxPages {
		if _, repeated := seen[cursor]; repeated {
			return fmt.Errorf("%w: cursor %q was returned again", ErrPagination, cursor)
		}
		seen[cursor] = struct{}{}

		query.Del("cursor")
		if cursor != "" {
			query.Set("cursor", cursor)
		}

		var envelope APIResponse[[]ListItem]
		err := doWithRetry(ctx, c, http.MethodGet, itemsPath+"?"+query.Encode(), nil, &envelope)
		if err != nil {
			return err
		}
		done, visitErr := visit(envelope.Result)
		if visitErr != nil {
			return visitErr
		}
		if done {
			return nil
		}

		cursor = envelope.ResultInfo.Cursors.After
		if cursor == "" {
			return nil
		}
	}

	return fmt.Errorf("%w: exceeded %d pages", ErrPagination, maxPages)
}

func withCursorRestarts(ctx context.Context, pass func() error) error {
	for range maxCursorRestarts {
		err := pass()
		if err == nil || ctx.Err() != nil || !isExpiredCursor(err) {
			return err
		}
	}
	return pass()
}

func pageParams(search string, perPage int) url.Values {
	params := url.Values{"per_page": {strconv.Itoa(perPage)}}
	if search != "" {
		params.Set("search", search)
	}
	return params
}

func searchTerm(prefix netip.Prefix) string {
	if prefix.Bits() == prefix.Addr().BitLen() {
		return prefix.Addr().String()
	}
	return prefix.String()
}
