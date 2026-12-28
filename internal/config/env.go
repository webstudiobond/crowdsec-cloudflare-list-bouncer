package config

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

func ensureTrailingSlash(rawURL string) string {
	if !strings.HasSuffix(rawURL, "/") {
		return rawURL + "/"
	}
	return rawURL
}

func hasControlChar(s string) bool {
	return strings.ContainsFunc(s, func(r rune) bool {
		return r < 0x20 || r == 0x7f
	})
}

func getEnvOrSecretFile(varName string) (val string, exists bool, err error) {
	if envVal, ok := os.LookupEnv(varName); ok {
		if trimmed := strings.TrimSpace(envVal); trimmed != "" {
			return trimmed, true, nil
		}
	}
	fileVar := varName + "_FILE"
	if filePath, ok := os.LookupEnv(fileVar); ok && filePath != "" {
		secret, readErr := readSecretFile(filePath, fileVar)
		if readErr != nil {
			return "", false, readErr
		}
		return secret, true, nil
	}
	return "", false, nil
}

func readSecretFile(filePath, fileVar string) (val string, err error) {
	file, openErr := os.Open(filepath.Clean(filePath))
	if openErr != nil {
		return "", fmt.Errorf("read secret file %q for %s: %w", filePath, fileVar, openErr)
	}
	defer func() {
		if closeErr := fileClose(file); closeErr != nil && err == nil {
			err = fmt.Errorf("close secret file %q for %s: %w", filePath, fileVar, closeErr)
		}
	}()

	data, readErr := io.ReadAll(io.LimitReader(file, maxSecretFileBytes+1))
	if readErr != nil {
		return "", fmt.Errorf("read secret file %q for %s: %w", filePath, fileVar, readErr)
	}
	if len(data) > maxSecretFileBytes {
		return "", fmt.Errorf("secret file %q for %s exceeds %d bytes", filePath, fileVar, maxSecretFileBytes)
	}
	return strings.TrimSpace(string(data)), nil
}

func expandEnv(raw string) (string, error) {
	if !strings.Contains(raw, "${") {
		return raw, nil
	}

	var out strings.Builder
	out.Grow(len(raw))
	remaining := raw

	for {
		start := strings.Index(remaining, "${")
		if start == -1 {
			out.WriteString(remaining)
			return out.String(), nil
		}
		end := strings.Index(remaining[start:], "}")
		if end == -1 {
			out.WriteString(remaining)
			return out.String(), nil
		}

		out.WriteString(remaining[:start])
		varName := remaining[start+2 : start+end]
		envVal, exists, err := getEnvOrSecretFile(varName)
		if err != nil {
			return "", fmt.Errorf("%w: %w", ErrInvalidValue, err)
		}
		if !exists || envVal == "" {
			return "", fmt.Errorf("%w: %q", ErrUnsetEnvironmentVariable, varName)
		}
		out.WriteString(envVal)
		remaining = remaining[start+end+1:]
	}
}
