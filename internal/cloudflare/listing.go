package cloudflare

import (
	"context"
	"fmt"
	"maps"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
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

// ListItems retrieves every item of a Cloudflare list, following cursor
// pagination to its end and restarting the pass when Cloudflare expires a cursor.
func (c *Client) ListItems(ctx context.Context, accountID, listID string) ([]ListItem, error) {
	var items []ListItem
	err := withCursorRestarts(ctx, func() error {
		items = nil
		return c.walkItemPages(ctx, accountID, listID, pageParams("", listPageSize), maxListPages, func(page []ListItem) bool {
			items = append(items, page...)
			return false
		})
	})
	if err != nil {
		return nil, fmt.Errorf("list items: %w", err)
	}

	return items, nil
}

// FindItemByIP searches the list for the item whose IP equals the given value
// exactly. Cloudflare matches the search term by prefix, so every candidate is
// verified through netip and a non-exact hit is never returned, which prevents
// deleting a neighbouring address such as 192.0.2.40 when 192.0.2.4 was requested.
func (c *Client) FindItemByIP(ctx context.Context, accountID, listID, ip string) (ListItem, bool, error) {
	target, ok := canonicalIP(ip)
	if !ok {
		return ListItem{}, false, fmt.Errorf("search item by ip %q: unparseable ip address", ip)
	}

	var match ListItem
	var found bool
	err := withCursorRestarts(ctx, func() error {
		match, found = ListItem{}, false
		return c.walkItemPages(ctx, accountID, listID, pageParams(searchTerm(target), searchPageSize), maxSearchPages, func(page []ListItem) bool {
			for _, item := range page {
				if candidate, valid := canonicalIP(item.IP); valid && candidate == target {
					match, found = item, true
					return true
				}
			}
			return false
		})
	})
	if err != nil {
		return ListItem{}, false, fmt.Errorf("search item by ip %q: %w", ip, err)
	}

	return match, found, nil
}

func (c *Client) walkItemPages(ctx context.Context, accountID, listID string, params url.Values, maxPages int, visit func([]ListItem) bool) error {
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
		if visit(envelope.Result) {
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

func canonicalIP(value string) (netip.Prefix, bool) {
	var prefix netip.Prefix
	var err error
	if strings.Contains(value, "/") {
		prefix, err = netip.ParsePrefix(value)
	} else {
		var addr netip.Addr
		addr, err = netip.ParseAddr(value)
		if err == nil && addr.Zone() == "" {
			prefix = netip.PrefixFrom(addr, addr.BitLen())
		}
	}
	if err != nil || !prefix.IsValid() {
		return netip.Prefix{}, false
	}

	masked := prefix.Masked()
	if masked.Bits() == masked.Addr().BitLen() {
		addr := masked.Addr().Unmap()
		return netip.PrefixFrom(addr, addr.BitLen()), true
	}
	return masked, true
}
