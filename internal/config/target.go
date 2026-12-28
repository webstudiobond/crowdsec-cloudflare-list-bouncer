package config

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
)

const (
	originWildcard = "*"
	originNull     = "null"
)

// TargetConfig represents an individual Cloudflare account and destination list target.
type TargetConfig struct {
	AllowedOriginsSet       map[string]struct{}
	AllowedDecisionTypesSet map[string]struct{}
	originPriorities        map[string]int
	Name                    string
	CFApiToken              string
	CFAccountID             string
	CFListID                string
	CFCommentPrefix         string
	AllowedOrigins          []string
	AllowedDecisionTypes    []string
	MaxListItems            int
	MergeSubnets            bool
}

type targetListKey struct {
	accountID string
	listID    string
}

// LoadTargets discovers and parses all target definitions within the specified directory.
func LoadTargets(dirPath string) ([]TargetConfig, error) {
	entries, err := os.ReadDir(filepath.Clean(dirPath))
	if err != nil {
		return nil, fmt.Errorf("read targets directory: %w", err)
	}

	targets := make([]TargetConfig, 0, len(entries))
	seenNames := make(map[string]string, len(entries))
	seenLists := make(map[targetListKey]string, len(entries))
	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		ext := filepath.Ext(entry.Name())
		if ext != ".yaml" && ext != ".yml" {
			continue
		}

		targetPath := filepath.Join(dirPath, entry.Name())
		target, loadErr := loadTargetFile(targetPath)
		if loadErr != nil {
			return nil, fmt.Errorf("parse target %q: %w", targetPath, loadErr)
		}
		if dupErr := validateUniqueTarget(seenNames, seenLists, &target, targetPath); dupErr != nil {
			return nil, dupErr
		}
		targets = append(targets, target)
	}

	if len(targets) == 0 {
		return nil, fmt.Errorf("%w in %s", ErrNoTargetsFound, dirPath)
	}

	return targets, nil
}

func validateUniqueTarget(seenNames map[string]string, seenLists map[targetListKey]string, target *TargetConfig, path string) error {
	if prev, exists := seenNames[target.Name]; exists {
		return fmt.Errorf("%w: duplicate target name %q in %s (already defined in %s)", ErrInvalidValue, target.Name, path, prev)
	}
	seenNames[target.Name] = path

	listKey := targetListKey{accountID: target.CFAccountID, listID: target.CFListID}
	if prev, exists := seenLists[listKey]; exists {
		return fmt.Errorf("%w: duplicate cloudflare list %s/%s in %s (already targeted by %s)",
			ErrInvalidValue, target.CFAccountID, target.CFListID, path, prev)
	}
	seenLists[listKey] = path
	return nil
}

// OriginPriority returns the priority index for origin (0 is highest) and whether
// the origin is permitted. Explicit entries match before "*" fallback, so origins
// listed after "*" receive lower priority than "*".
func (t *TargetConfig) OriginPriority(origin string) (int, bool) {
	if t.originPriorities != nil {
		if origin != originWildcard {
			if priority, ok := t.originPriorities[origin]; ok {
				return priority, true
			}
		}
		if priority, ok := t.originPriorities[originWildcard]; ok {
			return priority, true
		}
		return 0, false
	}

	if len(t.AllowedOrigins) > 0 {
		return originPriorityFromList(t.AllowedOrigins, origin)
	}

	if t.AllowedOriginsSet != nil {
		return originPriorityFromSet(t.AllowedOriginsSet, origin)
	}
	return 0, false
}

// AllowsDecisionType reports whether decisionType is permitted by this target.
func (t *TargetConfig) AllowsDecisionType(decisionType string) bool {
	if t.AllowedDecisionTypesSet != nil {
		_, ok := t.AllowedDecisionTypesSet[decisionType]
		return ok
	}
	return slices.ContainsFunc(t.AllowedDecisionTypes, func(entry string) bool {
		return strings.TrimSpace(entry) == decisionType
	})
}

// AllowsDecision reports whether both origin and decisionType are permitted by this target.
func (t *TargetConfig) AllowsDecision(origin, decisionType string) bool {
	if _, ok := t.OriginPriority(origin); !ok {
		return false
	}
	return t.AllowsDecisionType(decisionType)
}

// HasWildcardOrigin reports whether "*" is present in the target's allowed origins.
func (t *TargetConfig) HasWildcardOrigin() bool {
	if len(t.AllowedOrigins) > 0 {
		return slices.ContainsFunc(t.AllowedOrigins, func(entry string) bool {
			return strings.TrimSpace(entry) == originWildcard
		})
	}
	_, ok := t.AllowedOriginsSet[originWildcard]
	return ok
}

// NeedsUnfilteredStream reports whether LAPI stream queries must omit the origins filter
// because this target accepts "*" or empty ("null") origins.
func (t *TargetConfig) NeedsUnfilteredStream() bool {
	if len(t.AllowedOrigins) > 0 {
		return slices.ContainsFunc(t.AllowedOrigins, func(entry string) bool {
			trimmed := strings.TrimSpace(entry)
			return trimmed == originWildcard || trimmed == originNull
		})
	}
	if _, ok := t.AllowedOriginsSet[originWildcard]; ok {
		return true
	}
	if _, ok := t.AllowedOriginsSet[originNull]; ok {
		return true
	}
	_, ok := t.AllowedOriginsSet[""]
	return ok
}

// PriorityOrigins returns explicit non-empty origins ranked above the lowest tier
// (strictly before "*" when present, or all entries except the last when len > 1).
func (t *TargetConfig) PriorityOrigins() []string {
	norm := normalizeTokens(t.AllowedOrigins)
	var cutoff int
	if wIdx := slices.Index(norm, originWildcard); wIdx >= 0 {
		cutoff = wIdx
	} else if len(norm) > 1 {
		cutoff = len(norm) - 1
	} else {
		return nil
	}

	var origins []string
	for _, entry := range norm[:cutoff] {
		if entry == originNull || entry == originWildcard {
			continue
		}
		origins = append(origins, entry)
	}
	return origins
}

func loadTargetFile(path string) (target TargetConfig, err error) {
	file, openErr := os.Open(filepath.Clean(path))
	if openErr != nil {
		return TargetConfig{}, fmt.Errorf("open file: %w", openErr)
	}
	defer func() {
		if closeErr := fileClose(file); closeErr != nil && err == nil {
			err = fmt.Errorf("close file: %w", closeErr)
		}
	}()

	doc, docErr := ParseDocument(file)
	if docErr != nil {
		return TargetConfig{}, fmt.Errorf("parse document: %w", docErr)
	}

	baseName := strings.TrimSuffix(filepath.Base(path), filepath.Ext(path))
	target = TargetConfig{
		AllowedOrigins:       []string{"crowdsec", "cscli"},
		AllowedDecisionTypes: []string{"ban"},
		Name:                 baseName,
		CFCommentPrefix:      defaultCFCommentPrefix,
	}

	for k, v := range doc.Scalars {
		if scalarErr := applyTargetScalar(&target, k, v); scalarErr != nil {
			return TargetConfig{}, scalarErr
		}
	}

	for k, list := range doc.Lists {
		if listErr := applyTargetList(&target, k, list); listErr != nil {
			return TargetConfig{}, listErr
		}
	}

	if err := validateTarget(&target, path); err != nil {
		return TargetConfig{}, err
	}

	finalizeTargetPolicies(&target)
	return target, nil
}

func validateTarget(target *TargetConfig, path string) error {
	target.CFApiToken = strings.TrimSpace(target.CFApiToken)
	target.CFAccountID = strings.TrimSpace(target.CFAccountID)
	target.CFListID = strings.TrimSpace(target.CFListID)

	if target.CFApiToken == "" {
		return fmt.Errorf("%w: cf_api_token in %s", ErrMissingRequiredField, path)
	}
	if hasControlChar(target.CFApiToken) {
		return fmt.Errorf("%w: cf_api_token contains control characters in %s", ErrInvalidValue, path)
	}
	if target.CFAccountID == "" {
		return fmt.Errorf("%w: cf_account_id in %s", ErrMissingRequiredField, path)
	}
	if !isValidIdentifier(target.CFAccountID) {
		return fmt.Errorf("%w: invalid cf_account_id %q in %s", ErrInvalidValue, target.CFAccountID, path)
	}
	if target.CFListID == "" {
		return fmt.Errorf("%w: cf_list_id in %s", ErrMissingRequiredField, path)
	}
	if !isValidIdentifier(target.CFListID) {
		return fmt.Errorf("%w: invalid cf_list_id %q in %s", ErrInvalidValue, target.CFListID, path)
	}
	return nil
}

func isValidIdentifier(s string) bool {
	if s == "" {
		return false
	}
	for i := range len(s) {
		c := s[i]
		isAlpha := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
		isDigit := c >= '0' && c <= '9'
		if !isAlpha && !isDigit && c != '-' && c != '_' {
			return false
		}
	}
	return true
}

func finalizeTargetPolicies(target *TargetConfig) {
	target.AllowedOriginsSet = make(map[string]struct{}, len(target.AllowedOrigins))
	target.originPriorities = make(map[string]int, len(target.AllowedOrigins))
	for i, origin := range target.AllowedOrigins {
		key := origin
		if origin == originNull {
			key = ""
		}
		target.AllowedOriginsSet[key] = struct{}{}
		target.originPriorities[key] = i
	}

	target.AllowedDecisionTypesSet = make(map[string]struct{}, len(target.AllowedDecisionTypes))
	for _, dType := range target.AllowedDecisionTypes {
		target.AllowedDecisionTypesSet[dType] = struct{}{}
	}
}

func applyTargetScalar(target *TargetConfig, key, val string) error {
	expanded, err := expandEnv(val)
	if err != nil {
		return err
	}

	switch key {
	case "name":
		if strings.TrimSpace(expanded) != "" {
			target.Name = expanded
		}
	case "cf_api_token":
		target.CFApiToken = expanded
	case "cf_account_id":
		target.CFAccountID = expanded
	case "cf_list_id":
		target.CFListID = expanded
	case "cf_comment_prefix":
		target.CFCommentPrefix = expanded
	case "max_list_items":
		limit, parseErr := parseMaxListItems(expanded)
		if parseErr != nil {
			return parseErr
		}
		target.MaxListItems = limit
	case "merge_subnets":
		merge, parseErr := parseBool(expanded)
		if parseErr != nil {
			return parseErr
		}
		target.MergeSubnets = merge
	default:
		return fmt.Errorf("%w: unknown target configuration key %q", ErrInvalidValue, key)
	}
	return nil
}

func applyTargetList(target *TargetConfig, key string, list []string) error {
	if key != "allowed_origins" && key != "allowed_decision_types" {
		return fmt.Errorf("%w: unknown target list key %q", ErrInvalidValue, key)
	}
	if len(list) == 0 {
		return nil
	}

	expandedList := make([]string, 0, len(list))
	for _, item := range list {
		expanded, err := expandEnv(item)
		if err != nil {
			return err
		}
		expandedList = append(expandedList, expanded)
	}

	normalized := normalizeTokens(expandedList)
	if len(normalized) == 0 {
		return fmt.Errorf("%w: %s must contain at least one entry", ErrInvalidValue, key)
	}

	if key == "allowed_origins" {
		target.AllowedOrigins = normalized
	} else {
		target.AllowedDecisionTypes = normalized
	}
	return nil
}

func normalizeTokens(entries []string) []string {
	result := make([]string, 0, len(entries))
	for _, entry := range entries {
		trimmed := strings.TrimSpace(entry)
		if trimmed == "" || slices.Contains(result, trimmed) {
			continue
		}
		result = append(result, trimmed)
	}
	return result
}

func originPriorityFromList(entries []string, origin string) (int, bool) {
	norm := normalizeTokens(entries)
	wildcardIdx := -1
	for i, entry := range norm {
		if entry == originWildcard {
			wildcardIdx = i
			continue
		}
		key := entry
		if entry == originNull {
			key = ""
		}
		if origin != originWildcard && origin == key {
			return i, true
		}
	}
	if wildcardIdx >= 0 {
		return wildcardIdx, true
	}
	return 0, false
}

func originPriorityFromSet(allowed map[string]struct{}, origin string) (int, bool) {
	if origin != originWildcard {
		if _, ok := allowed[origin]; ok {
			return 0, true
		}
		if origin == "" {
			if _, ok := allowed[originNull]; ok {
				return 0, true
			}
		}
	}
	if _, ok := allowed[originWildcard]; ok {
		return 0, true
	}
	return 0, false
}

func parseMaxListItems(val string) (int, error) {
	num, err := strconv.Atoi(strings.TrimSpace(val))
	if err != nil {
		return 0, fmt.Errorf("%w: invalid max_list_items %q: %w", ErrInvalidValue, val, err)
	}
	if num < 0 {
		return 0, fmt.Errorf("%w: max_list_items must be non-negative, got %d", ErrInvalidValue, num)
	}
	return num, nil
}

func parseBool(val string) (bool, error) {
	parsed, err := strconv.ParseBool(strings.TrimSpace(val))
	if err != nil {
		return false, fmt.Errorf("%w: invalid merge_subnets %q: %w", ErrInvalidValue, val, err)
	}
	return parsed, nil
}
