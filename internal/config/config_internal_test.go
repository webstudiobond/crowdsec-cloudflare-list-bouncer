package config

import (
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func mockFileCloseFail(_ *os.File) error {
	return errors.New("simulated file close failure")
}

func TestDefaultFileClose(t *testing.T) {
	tempFile, err := os.CreateTemp(t.TempDir(), "close-test-*")
	if err != nil {
		t.Fatalf("failed to create temp file: %v", err)
	}

	if err := defaultFileClose(tempFile); err != nil {
		t.Fatalf("defaultFileClose() failed: %v", err)
	}

	if err := defaultFileClose(tempFile); err == nil {
		t.Fatal("defaultFileClose() on already closed file expected error, got nil")
	}
}

func TestLoadMainFile_CloseError(t *testing.T) {
	prev := fileClose
	fileClose = mockFileCloseFail
	t.Cleanup(func() {
		fileClose = prev
	})

	mainFile := filepath.Join(t.TempDir(), "main.yaml")
	if err := os.WriteFile(mainFile, []byte("api_key: secret-key\n"), 0o600); err != nil {
		t.Fatalf("write main file: %v", err)
	}

	var cfg MainConfig
	err := loadMainFile(mainFile, &cfg)
	if err == nil || !strings.Contains(err.Error(), "close file") {
		t.Fatalf("expected close error, got %v", err)
	}
}

func TestParseLogLevel_Variants(t *testing.T) {
	lvlError, err := parseLogLevel("error")
	if err != nil || lvlError != slog.LevelError {
		t.Fatalf("parseLogLevel(error) = %v, err = %v", lvlError, err)
	}

	lvlWarn, err := parseLogLevel("warning")
	if err != nil || lvlWarn != slog.LevelWarn {
		t.Fatalf("parseLogLevel(warning) = %v, err = %v", lvlWarn, err)
	}
}

func TestParsePollInterval(t *testing.T) {
	tests := []struct {
		name    string
		input   string
		want    time.Duration
		wantErr bool
	}{
		{name: "valid duration", input: " 15s ", want: 15 * time.Second},
		{name: "zero rejected", input: "0s", wantErr: true},
		{name: "negative rejected", input: "-2s", wantErr: true},
		{name: "garbage rejected", input: "not-a-duration", wantErr: true},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := parsePollInterval(tc.input)
			if (err != nil) != tc.wantErr {
				t.Fatalf("parsePollInterval(%q) error = %v, wantErr %v", tc.input, err, tc.wantErr)
			}
			if !tc.wantErr && got != tc.want {
				t.Fatalf("parsePollInterval(%q) = %v, want %v", tc.input, got, tc.want)
			}
		})
	}
}

func TestParseLogType(t *testing.T) {
	tests := []struct {
		name    string
		input   string
		want    string
		wantErr bool
	}{
		{name: "text", input: "TEXT", want: "text"},
		{name: "json", input: " json ", want: "json"},
		{name: "unsupported", input: "yaml", wantErr: true},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := parseLogType(tc.input)
			if (err != nil) != tc.wantErr {
				t.Fatalf("parseLogType(%q) error = %v, wantErr %v", tc.input, err, tc.wantErr)
			}
			if !tc.wantErr && got != tc.want {
				t.Fatalf("parseLogType(%q) = %q, want %q", tc.input, got, tc.want)
			}
		})
	}
}

func TestApplyMainEnvOverrides_TargetsDir(t *testing.T) {
	t.Setenv("TARGETS_DIR", "/custom/targets/directory")
	var cfg MainConfig
	if err := applyMainEnvOverrides(&cfg); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if cfg.TargetsDir != "/custom/targets/directory" {
		t.Fatalf("TargetsDir = %q, want /custom/targets/directory", cfg.TargetsDir)
	}
}
