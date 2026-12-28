package cloudflare

import (
	"strings"
	"testing"
)

func TestOperationError(t *testing.T) {
	tests := []struct {
		name   string
		reason string
		want   string
	}{
		{
			name:   "missing reason falls back to a placeholder",
			reason: "",
			want:   "no error details reported",
		},
		{
			name:   "short reason is kept verbatim",
			reason: "duplicate item rejected",
			want:   "duplicate item rejected",
		},
		{
			name:   "oversized reason is truncated",
			reason: strings.Repeat("r", maxErrorBodyBytes+30),
			want:   strings.Repeat("r", maxErrorBodyBytes),
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := operationError(BulkOperation{Error: tc.reason}); got != tc.want {
				t.Fatalf("operationError() length = %d, want %d", len(got), len(tc.want))
			}
		})
	}
}
