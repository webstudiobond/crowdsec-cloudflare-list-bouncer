// Package config provides configuration parsing, expansion, and validation
// for the CrowdSec Cloudflare list bouncer daemon.
package config

import (
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"
)

// Sentinel errors returned during configuration loading and validation.
var (
	ErrMissingRequiredField     = errors.New("missing required configuration field")
	ErrInvalidValue             = errors.New("invalid configuration value")
	ErrNoTargetsFound           = errors.New("no target configurations found")
	ErrUnsetEnvironmentVariable = errors.New("unset environment variable in configuration")
)

func defaultFileClose(f *os.File) error {
	if err := f.Close(); err != nil {
		return fmt.Errorf("close file: %w", err)
	}
	return nil
}

var fileClose = defaultFileClose

const (
	defaultAPIURL               = "http://127.0.0.1:8080/"
	defaultPollInterval         = 10 * time.Second
	defaultLogType              = "text"
	defaultTargetsDir           = "/etc/crowdsec/bouncers/cloudflare-list-targets.d/"
	defaultCFCommentPrefix      = "crowdsec"
	defaultMaxResponseBodyBytes = 16 * 1024 * 1024
	minMaxResponseBodyMB        = 16
	maxMaxResponseBodyMB        = 512
	maxSecretFileBytes          = 64 * 1024
)

// MainConfig aggregates the primary daemon settings and all active Cloudflare sync targets.
type MainConfig struct {
	APIURL               string
	APIKey               string
	LogType              string
	TargetsDir           string
	Targets              []TargetConfig
	PollInterval         time.Duration
	LogLevel             slog.Level
	MaxResponseBodyBytes int64
}

// Load reads and validates the primary configuration file and its associated target directory.
func Load(mainConfigPath string) (MainConfig, error) {
	cfg := MainConfig{
		Targets:              make([]TargetConfig, 0),
		APIURL:               defaultAPIURL,
		LogType:              defaultLogType,
		TargetsDir:           defaultTargetsDir,
		PollInterval:         defaultPollInterval,
		LogLevel:             slog.LevelInfo,
		MaxResponseBodyBytes: defaultMaxResponseBodyBytes,
	}

	if mainConfigPath != "" {
		if err := loadMainFile(mainConfigPath, &cfg); err != nil {
			return MainConfig{}, fmt.Errorf("load main config %q: %w", mainConfigPath, err)
		}
	}

	if err := applyMainEnvOverrides(&cfg); err != nil {
		return MainConfig{}, fmt.Errorf("apply environment overrides: %w", err)
	}

	if cfg.APIKey == "" {
		return MainConfig{}, fmt.Errorf("%w: api_key (or CS_LAPI_KEY)", ErrMissingRequiredField)
	}

	targets, err := LoadTargets(cfg.TargetsDir)
	if err != nil {
		return MainConfig{}, fmt.Errorf("load targets from %q: %w", cfg.TargetsDir, err)
	}
	cfg.Targets = targets

	return cfg, nil
}

func loadMainFile(path string, cfg *MainConfig) (err error) {
	file, openErr := os.Open(filepath.Clean(path))
	if openErr != nil {
		return fmt.Errorf("open file: %w", openErr)
	}
	defer func() {
		if closeErr := fileClose(file); closeErr != nil && err == nil {
			err = fmt.Errorf("close file: %w", closeErr)
		}
	}()

	doc, docErr := ParseDocument(file)
	if docErr != nil {
		return fmt.Errorf("parse document: %w", docErr)
	}

	if len(doc.Lists) > 0 {
		listKeys := slices.Sorted(maps.Keys(doc.Lists))
		return fmt.Errorf("%w: unexpected list configuration key %q", ErrInvalidValue, listKeys[0])
	}

	for k, v := range doc.Scalars {
		if scalarErr := applyMainScalar(cfg, k, v); scalarErr != nil {
			return scalarErr
		}
	}

	return nil
}

func applyMainScalar(cfg *MainConfig, key, val string) error {
	expanded, err := expandEnv(val)
	if err != nil {
		return err
	}

	switch key {
	case "api_url":
		cfg.APIURL = ensureTrailingSlash(expanded)
	case "api_key":
		cfg.APIKey = expanded
	case "poll_interval":
		dur, parseErr := parsePollInterval(expanded)
		if parseErr != nil {
			return parseErr
		}
		cfg.PollInterval = dur
	case "log_level":
		lvl, lvlErr := parseLogLevel(expanded)
		if lvlErr != nil {
			return lvlErr
		}
		cfg.LogLevel = lvl
	case "log_type":
		logType, typeErr := parseLogType(expanded)
		if typeErr != nil {
			return typeErr
		}
		cfg.LogType = logType
	case "targets_dir":
		cfg.TargetsDir = expanded
	case "max_response_body_mb":
		bytesVal, parseErr := parseMaxResponseBodyMB(expanded)
		if parseErr != nil {
			return parseErr
		}
		cfg.MaxResponseBodyBytes = bytesVal
	default:
		return fmt.Errorf("%w: unknown configuration key %q", ErrInvalidValue, key)
	}
	return nil
}

func applyMainEnvOverrides(cfg *MainConfig) error {
	if err := applySecretEnvOverrides(cfg); err != nil {
		return err
	}

	if envVal := os.Getenv("POLL_INTERVAL"); envVal != "" {
		if dur, parseErr := parsePollInterval(envVal); parseErr == nil {
			cfg.PollInterval = dur
		}
	}
	if envVal := os.Getenv("LOG_LEVEL"); envVal != "" {
		if level, parseErr := parseLogLevel(envVal); parseErr == nil {
			cfg.LogLevel = level
		}
	}
	if envVal := os.Getenv("LOG_TYPE"); envVal != "" {
		if logType, parseErr := parseLogType(envVal); parseErr == nil {
			cfg.LogType = logType
		}
	}
	if envVal := os.Getenv("TARGETS_DIR"); envVal != "" {
		cfg.TargetsDir = envVal
	}
	if envVal := os.Getenv("MAX_RESPONSE_BODY_MB"); envVal != "" {
		if bytesVal, parseErr := parseMaxResponseBodyMB(envVal); parseErr == nil {
			cfg.MaxResponseBodyBytes = bytesVal
		}
	}
	return nil
}

func applySecretEnvOverrides(cfg *MainConfig) error {
	val, exists, err := getEnvOrSecretFile("CS_LAPI_URL")
	if err != nil {
		return fmt.Errorf("%w: %w", ErrInvalidValue, err)
	}
	if exists && val != "" {
		cfg.APIURL = ensureTrailingSlash(val)
	}

	val, exists, err = getEnvOrSecretFile("CS_LAPI_KEY")
	if err != nil {
		return fmt.Errorf("%w: %w", ErrInvalidValue, err)
	}
	if exists && val != "" {
		cfg.APIKey = val
	}
	return nil
}

func parsePollInterval(val string) (time.Duration, error) {
	dur, err := time.ParseDuration(strings.TrimSpace(val))
	if err != nil {
		return 0, fmt.Errorf("%w: invalid poll_interval %q: %w", ErrInvalidValue, val, err)
	}
	if dur <= 0 {
		return 0, fmt.Errorf("%w: poll_interval must be positive, got %s", ErrInvalidValue, dur)
	}
	return dur, nil
}

func parseLogType(val string) (string, error) {
	switch normalized := strings.ToLower(strings.TrimSpace(val)); normalized {
	case "text", "json":
		return normalized, nil
	default:
		return "", fmt.Errorf("%w: unknown log_type %q", ErrInvalidValue, val)
	}
}

func parseMaxResponseBodyMB(val string) (int64, error) {
	num, err := strconv.ParseInt(strings.TrimSpace(val), 10, 64)
	if err != nil {
		return 0, fmt.Errorf("%w: invalid max_response_body_mb %q: %w", ErrInvalidValue, val, err)
	}
	if num < minMaxResponseBodyMB || num > maxMaxResponseBodyMB {
		return 0, fmt.Errorf("%w: max_response_body_mb must be between %d and %d, got %d", ErrInvalidValue, minMaxResponseBodyMB, maxMaxResponseBodyMB, num)
	}
	return num * 1024 * 1024, nil
}

func parseLogLevel(val string) (slog.Level, error) {
	switch strings.ToLower(strings.TrimSpace(val)) {
	case "debug":
		return slog.LevelDebug, nil
	case "info":
		return slog.LevelInfo, nil
	case "warn", "warning":
		return slog.LevelWarn, nil
	case "error":
		return slog.LevelError, nil
	default:
		return slog.LevelInfo, fmt.Errorf("%w: unknown log level %q", ErrInvalidValue, val)
	}
}
