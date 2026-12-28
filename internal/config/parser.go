package config

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"strings"
)

const maxConfigFileBytes = 1024 * 1024

// Sentinel errors returned during configuration file syntax parsing.
var (
	ErrInvalidLine           = errors.New("invalid configuration line")
	ErrUnexpectedIndentation = errors.New("unexpected indentation in list item")
)

// ParsedDocument contains key-value pairs and key-list collections extracted
// from a flat YAML-compatible configuration file.
type ParsedDocument struct {
	Scalars map[string]string
	Lists   map[string][]string
}

// ParseDocument scans a configuration stream and organizes flat scalar keys
// and single-level string lists without relying on external YAML libraries.
func ParseDocument(r io.Reader) (*ParsedDocument, error) {
	limited := &io.LimitedReader{R: r, N: maxConfigFileBytes + 1}
	scanner := bufio.NewScanner(limited)
	doc := &ParsedDocument{
		Scalars: make(map[string]string),
		Lists:   make(map[string][]string),
	}
	seenKeys := make(map[string]struct{})

	var activeListKey string
	lineNumber := 0

	for scanner.Scan() {
		lineNumber++
		rawLine := scanner.Text()
		trimmed := strings.TrimSpace(rawLine)

		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}

		if strings.HasPrefix(rawLine, "  - ") {
			if activeListKey == "" {
				return nil, fmt.Errorf("%w at line %d: list item without parent key", ErrUnexpectedIndentation, lineNumber)
			}
			itemVal := cleanValue(strings.TrimPrefix(rawLine, "  - "))
			doc.Lists[activeListKey] = append(doc.Lists[activeListKey], itemVal)
			continue
		}

		activeListKey = ""

		key, val, found := strings.Cut(trimmed, ":")
		if !found {
			return nil, fmt.Errorf("%w at line %d: missing colon delimiter", ErrInvalidLine, lineNumber)
		}

		key = strings.TrimSpace(key)
		val = strings.TrimSpace(val)

		if key == "" {
			return nil, fmt.Errorf("%w at line %d: empty key", ErrInvalidLine, lineNumber)
		}
		if _, exists := seenKeys[key]; exists {
			return nil, fmt.Errorf("%w: duplicate key %q at line %d", ErrInvalidValue, key, lineNumber)
		}
		seenKeys[key] = struct{}{}

		if val == "" {
			activeListKey = key
			doc.Lists[key] = make([]string, 0)
			continue
		}

		doc.Scalars[key] = cleanValue(val)
	}

	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("scan configuration: %w", err)
	}
	if limited.N == 0 {
		return nil, fmt.Errorf("%w: configuration exceeds %d bytes", ErrInvalidValue, maxConfigFileBytes)
	}

	return doc, nil
}

func cleanValue(raw string) string {
	val := strings.TrimSpace(raw)
	if len(val) >= 2 && (val[0] == '"' || val[0] == '\'') {
		quote := val[0]
		if closeIdx := strings.IndexByte(val[1:], quote); closeIdx >= 0 {
			tail := strings.TrimSpace(val[closeIdx+2:])
			if tail == "" || strings.HasPrefix(tail, "#") {
				return val[1 : closeIdx+1]
			}
		}
	}
	if before, _, found := strings.Cut(val, " #"); found {
		val = strings.TrimSpace(before)
	}
	return val
}
