package config_test

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/webstudiobond/crowdsec-cloudflare-list-bouncer/internal/config"
)

func TestLoadTargets_FilteringAndErrors(t *testing.T) {
	tempDir := t.TempDir()

	if _, err := config.LoadTargets(filepath.Join(tempDir, "missing-dir")); err == nil {
		t.Fatal("expected error for nonexistent targets dir, got nil")
	}

	emptyDir := makeTargetsDir(t, tempDir, "empty-dir")
	if _, err := config.LoadTargets(emptyDir); !errors.Is(err, config.ErrNoTargetsFound) {
		t.Fatalf("expected ErrNoTargetsFound, got %v", err)
	}

	filterDir := makeTargetsDir(t, tempDir, "filter-dir")
	if err := os.Mkdir(filepath.Join(filterDir, "nested-subdir"), 0o700); err != nil {
		t.Fatalf("failed to create nested dir: %v", err)
	}
	writeFile(t, filepath.Join(filterDir, "ignore.txt"), "not yaml")
	writeValidTarget(t, filterDir, "target.yml", "")

	targets, err := config.LoadTargets(filterDir)
	if err != nil {
		t.Fatalf("unexpected LoadTargets error: %v", err)
	}
	if len(targets) != 1 {
		t.Fatalf("expected 1 target from yml file, got %d", len(targets))
	}

	tests := []struct {
		wantErr error
		name    string
		content string
	}{
		{name: "syntax error", content: "broken_target_without_colon", wantErr: config.ErrInvalidLine},
		{name: "unknown scalar key", content: "cf_api_token: t\ncf_account_id: a\ncf_list_id: l\nmax_list_item: 10\n", wantErr: config.ErrInvalidValue},
		{name: "unknown list key", content: "cf_api_token: t\ncf_account_id: a\ncf_list_id: l\nunknown_list:\n  - x\n", wantErr: config.ErrInvalidValue},
		{name: "negative max_list_items", content: "cf_api_token: t\ncf_account_id: a\ncf_list_id: l\nmax_list_items: -1\n", wantErr: config.ErrInvalidValue},
		{name: "non-numeric max_list_items", content: "cf_api_token: t\ncf_account_id: a\ncf_list_id: l\nmax_list_items: abc\n", wantErr: config.ErrInvalidValue},
		{name: "invalid merge_subnets", content: "cf_api_token: t\ncf_account_id: a\ncf_list_id: l\nmerge_subnets: maybe\n", wantErr: config.ErrInvalidValue},
		{name: "whitespace-only allowed_origins", content: "cf_api_token: t\ncf_account_id: a\ncf_list_id: l\nallowed_origins:\n  - \"   \"\n", wantErr: config.ErrInvalidValue},
		{name: "whitespace-only allowed_decision_types", content: "cf_api_token: t\ncf_account_id: a\ncf_list_id: l\nallowed_decision_types:\n  - \"   \"\n", wantErr: config.ErrInvalidValue},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			dir := makeTargetsDir(t, t.TempDir(), "bad")
			writeFile(t, filepath.Join(dir, "target.yaml"), tc.content)
			if _, err := config.LoadTargets(dir); !errors.Is(err, tc.wantErr) {
				t.Fatalf("LoadTargets() error = %v, want %v", err, tc.wantErr)
			}
		})
	}
}

func TestLoadTargets_NewOptionsAndPriorities(t *testing.T) {
	dir := makeTargetsDir(t, t.TempDir(), "new-opts")
	writeValidTarget(t, dir, "main.yaml", `
max_list_items: 5000
merge_subnets: true
allowed_origins:
  - " manual_src "
  - engine_src
  - manual_src
  - null
  - "*"
  - community_feed
allowed_decision_types:
  - block_action
  - " challenge_action "
  - block_action
`)

	targets, err := config.LoadTargets(dir)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	target := &targets[0]

	if target.MaxListItems != 5000 {
		t.Errorf("MaxListItems = %d, want 5000", target.MaxListItems)
	}
	if !target.MergeSubnets {
		t.Error("MergeSubnets = false, want true")
	}
	wantOrigins := []string{"manual_src", "engine_src", "null", "*", "community_feed"}
	if !slices.Equal(target.AllowedOrigins, wantOrigins) {
		t.Errorf("AllowedOrigins = %v, want %v", target.AllowedOrigins, wantOrigins)
	}
	wantTypes := []string{"block_action", "challenge_action"}
	if !slices.Equal(target.AllowedDecisionTypes, wantTypes) {
		t.Errorf("AllowedDecisionTypes = %v, want %v", target.AllowedDecisionTypes, wantTypes)
	}

	priorityTests := []struct {
		origin string
		want   int
	}{
		{origin: wantOrigins[0], want: 0},
		{origin: wantOrigins[1], want: 1},
		{origin: "", want: 2},
		{origin: "unknown_feed", want: 3},
		{origin: wantOrigins[3], want: 3},
		{origin: wantOrigins[4], want: 4},
	}
	for _, tc := range priorityTests {
		got, ok := target.OriginPriority(tc.origin)
		if !ok || got != tc.want {
			t.Errorf("OriginPriority(%q) = (%d, %v), want (%d, true)", tc.origin, got, ok, tc.want)
		}
	}

	if !target.AllowsDecision(wantOrigins[4], wantTypes[1]) || target.AllowsDecision(wantOrigins[4], "throttle_action") {
		t.Error("unexpected AllowsDecision result")
	}
	if !target.HasWildcardOrigin() || !target.NeedsUnfilteredStream() {
		t.Error("expected HasWildcardOrigin and NeedsUnfilteredStream to be true")
	}
	if got := target.PriorityOrigins(); !slices.Equal(got, wantOrigins[:2]) {
		t.Errorf("PriorityOrigins() = %v, want %v", got, wantOrigins[:2])
	}
}

func TestTargetConfig_NoWildcardAndNullOnly(t *testing.T) {
	t.Run("loaded without wildcard rejects literal star", func(t *testing.T) {
		dir := makeTargetsDir(t, t.TempDir(), "no-wildcard")
		writeValidTarget(t, dir, "target.yaml", "allowed_origins:\n  - cli_src\n  - detector_src\n  - ext_feed\n")
		targets, err := config.LoadTargets(dir)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		target := &targets[0]
		if _, ok := target.OriginPriority("*"); ok {
			t.Error("literal '*' must not match when wildcard is absent")
		}
		if _, ok := target.OriginPriority("unlisted"); ok {
			t.Error("unexpected match for unlisted origin")
		}
		if target.HasWildcardOrigin() || target.NeedsUnfilteredStream() {
			t.Error("expected HasWildcardOrigin and NeedsUnfilteredStream to be false")
		}
		if got := target.PriorityOrigins(); !slices.Equal(got, []string{"cli_src", "detector_src"}) {
			t.Errorf("PriorityOrigins() = %v, want [cli_src detector_src]", got)
		}
	})

	t.Run("loaded with null origin needs unfiltered stream", func(t *testing.T) {
		dir := makeTargetsDir(t, t.TempDir(), "null-origin")
		writeValidTarget(t, dir, "target.yaml", "allowed_origins:\n  - null\n")
		targets, err := config.LoadTargets(dir)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		target := &targets[0]
		if target.HasWildcardOrigin() || !target.NeedsUnfilteredStream() {
			t.Error("expected HasWildcardOrigin=false and NeedsUnfilteredStream=true")
		}
		if got := target.PriorityOrigins(); got != nil {
			t.Errorf("PriorityOrigins() = %v, want nil", got)
		}
	})
}

func TestTargetConfig_StructLiteralOriginsOnly(t *testing.T) {
	target := config.TargetConfig{
		AllowedOrigins:       []string{"pri_zero", "*", "pri_two"},
		AllowedDecisionTypes: []string{"deny_action"},
	}

	checks := []struct {
		origin string
		want   int
		wantOK bool
	}{
		{origin: "pri_zero", want: 0, wantOK: true},
		{origin: "fallback_origin", want: 1, wantOK: true},
		{origin: "pri_two", want: 2, wantOK: true},
	}
	for _, tc := range checks {
		got, ok := target.OriginPriority(tc.origin)
		if ok != tc.wantOK || got != tc.want {
			t.Errorf("OriginPriority(%q) = (%d, %v), want (%d, %v)", tc.origin, got, ok, tc.want, tc.wantOK)
		}
	}

	if !target.AllowsDecision("fallback_origin", "deny_action") || target.AllowsDecision("fallback_origin", "captcha") {
		t.Error("unexpected AllowsDecision result on literal target")
	}
	if !target.HasWildcardOrigin() || !target.NeedsUnfilteredStream() {
		t.Error("expected wildcard and unfiltered stream flags to be true")
	}
}

func TestTargetConfig_NullOriginLiterals(t *testing.T) {
	cases := []struct {
		build func(token string) config.TargetConfig
		name  string
	}{
		{
			name: "AllowedOrigins only",
			build: func(token string) config.TargetConfig {
				return config.TargetConfig{AllowedOrigins: []string{token}}
			},
		},
		{
			name: "AllowedOriginsSet only",
			build: func(token string) config.TargetConfig {
				return config.TargetConfig{
					AllowedOriginsSet:       map[string]struct{}{token: {}},
					AllowedDecisionTypesSet: map[string]struct{}{"block_rule": {}},
				}
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			target := tc.build("null")
			if p, ok := target.OriginPriority(""); !ok || p != 0 {
				t.Errorf("empty origin priority = (%d, %v), want (0, true)", p, ok)
			}
			if _, ok := target.OriginPriority("other_src"); ok {
				t.Error("other_src should not match null-only target")
			}
			if target.HasWildcardOrigin() || !target.NeedsUnfilteredStream() {
				t.Error("expected HasWildcardOrigin=false and NeedsUnfilteredStream=true")
			}
		})
	}
}

func TestTargetConfig_StructLiteralSetsOnly(t *testing.T) {
	cases := []struct {
		originsSet   map[string]struct{}
		name         string
		origin       string
		decisionType string
		wantAllowed  bool
		wantWildcard bool
		wantUnfilt   bool
	}{
		{
			name:         "explicit hit",
			originsSet:   map[string]struct{}{"alpha_src": {}},
			origin:       "alpha_src",
			decisionType: "drop_rule",
			wantAllowed:  true,
		},
		{
			name:         "empty key needs unfiltered stream",
			originsSet:   map[string]struct{}{"": {}},
			origin:       "",
			decisionType: "deny_rule",
			wantAllowed:  true,
			wantUnfilt:   true,
		},
		{
			name:         "wildcard hit",
			originsSet:   map[string]struct{}{"*": {}},
			origin:       "any_origin",
			decisionType: "reject_rule",
			wantAllowed:  true,
			wantWildcard: true,
			wantUnfilt:   true,
		},
		{
			name:         "disallowed origin",
			originsSet:   map[string]struct{}{"beta_src": {}},
			origin:       "gamma_src",
			decisionType: "limit_rule",
			wantAllowed:  false,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			target := config.TargetConfig{
				AllowedOriginsSet:       tc.originsSet,
				AllowedDecisionTypesSet: map[string]struct{}{tc.decisionType: {}},
			}
			if got := target.AllowsDecision(tc.origin, tc.decisionType); got != tc.wantAllowed {
				t.Errorf("AllowsDecision() = %v, want %v", got, tc.wantAllowed)
			}
			if got := target.HasWildcardOrigin(); got != tc.wantWildcard {
				t.Errorf("HasWildcardOrigin() = %v, want %v", got, tc.wantWildcard)
			}
			if got := target.NeedsUnfilteredStream(); got != tc.wantUnfilt {
				t.Errorf("NeedsUnfilteredStream() = %v, want %v", got, tc.wantUnfilt)
			}
		})
	}
}

func TestTargetConfig_ZeroValue(t *testing.T) {
	var zero config.TargetConfig
	if _, ok := zero.OriginPriority("probe_src"); ok {
		t.Error("zero TargetConfig must deny all origins")
	}
	if zero.AllowsDecision("probe_src", "drop_action") {
		t.Error("zero TargetConfig must deny all decisions")
	}
	if zero.HasWildcardOrigin() || zero.NeedsUnfilteredStream() {
		t.Error("zero TargetConfig must not enable wildcard or unfiltered stream")
	}
	if zero.PriorityOrigins() != nil {
		t.Errorf("zero TargetConfig PriorityOrigins() = %v, want nil", zero.PriorityOrigins())
	}
}

func TestTargetConfig_AllowsDecisionType(t *testing.T) {
	fromSlice := config.TargetConfig{AllowedDecisionTypes: []string{" ban ", "captcha"}}
	if !fromSlice.AllowsDecisionType("ban") || fromSlice.AllowsDecisionType("throttle") {
		t.Fatal("unexpected AllowsDecisionType result for slice config")
	}

	fromSet := config.TargetConfig{AllowedDecisionTypesSet: map[string]struct{}{"drop": {}}}
	if !fromSet.AllowsDecisionType("drop") || fromSet.AllowsDecisionType("allow") {
		t.Fatal("unexpected AllowsDecisionType result for set config")
	}
}

func TestLoadTargets_RejectsDuplicates(t *testing.T) {
	tests := []struct {
		name   string
		first  string
		second string
	}{
		{
			name:   "duplicate target name",
			first:  "name: shared-name\ncf_api_token: tok-a\ncf_account_id: acc-a\ncf_list_id: list-a\n",
			second: "name: shared-name\ncf_api_token: tok-b\ncf_account_id: acc-b\ncf_list_id: list-b\n",
		},
		{
			name:   "duplicate account and list id",
			first:  "name: first-target\ncf_api_token: tok-1\ncf_account_id: shared-acc\ncf_list_id: shared-list\n",
			second: "name: second-target\ncf_api_token: tok-2\ncf_account_id: shared-acc\ncf_list_id: shared-list\n",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			dir := makeTargetsDir(t, t.TempDir(), "dups")
			writeFile(t, filepath.Join(dir, "a.yaml"), tc.first)
			writeFile(t, filepath.Join(dir, "b.yaml"), tc.second)
			if _, err := config.LoadTargets(dir); !errors.Is(err, config.ErrInvalidValue) {
				t.Fatalf("LoadTargets() error = %v, want ErrInvalidValue", err)
			}
		})
	}
}
