package cloudflare

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
)

func TestAddItems_MarshalError(t *testing.T) {
	stubJSONMarshal(t)

	client := NewClient("cf-auth-add", nil)
	err := client.AddItems(context.Background(), "acc-add", "list-add", []ItemPayload{{IP: "198.51.100.7"}})
	if !errors.Is(err, errSimulatedMarshal) || !strings.Contains(err.Error(), "add items batch [0:1]: marshal add items payload") {
		t.Fatalf("AddItems() error = %q, want the marshal context wrapping %v", err, errSimulatedMarshal)
	}
}

func TestDeleteItems_MarshalError(t *testing.T) {
	stubJSONMarshal(t)

	client := NewClient("cf-auth-del", nil)
	err := client.DeleteItems(context.Background(), "acc-del", "list-del", []string{"id-del-1"})
	if !errors.Is(err, errSimulatedMarshal) || !strings.Contains(err.Error(), "delete items batch [0:1]: marshal delete items payload") {
		t.Fatalf("DeleteItems() error = %q, want the marshal context wrapping %v", err, errSimulatedMarshal)
	}
}

func withDuplicates(uniques ...string) []string {
	repeated := make([]string, 0, len(uniques)*3+2)
	repeated = append(repeated, "", "  ")
	for _, unique := range uniques {
		repeated = append(repeated, unique, " ", unique, unique)
	}
	return repeated
}

func TestDedupeItemIDs(t *testing.T) {
	tests := []struct {
		name string
		ids  []string
		want []string
	}{
		{
			name: "nil input",
			ids:  nil,
			want: []string{},
		},
		{
			name: "unique identifiers keep their order",
			ids:  []string{"id-order-b", "id-order-a", "id-order-c"},
			want: []string{"id-order-b", "id-order-a", "id-order-c"},
		},
		{
			name: "duplicates collapse to the first occurrence",
			ids:  withDuplicates("id-dup-a", "id-dup-b"),
			want: []string{"id-dup-a", "id-dup-b"},
		},
		{
			name: "empty and blank identifiers are dropped",
			ids:  []string{"", "  ", "\t", "id-blank-a", "", "id-blank-b"},
			want: []string{"id-blank-a", "id-blank-b"},
		},
		{
			name: "padded identifiers are trimmed before deduplication",
			ids:  []string{" id-trim ", "id-trim", "  id-trim-2"},
			want: []string{"id-trim", "id-trim-2"},
		},
		{
			name: "case differences are treated as distinct identifiers",
			ids:  []string{"id-case", "ID-CASE"},
			want: []string{"id-case", "ID-CASE"},
		},
		{
			name: "only blank identifiers yield an empty result",
			ids:  []string{"", " ", ""},
			want: []string{},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := dedupeItemIDs(tc.ids)
			if !slices.Equal(got, tc.want) {
				t.Fatalf("dedupeItemIDs() = %q, want %q", got, tc.want)
			}
		})
	}
}
