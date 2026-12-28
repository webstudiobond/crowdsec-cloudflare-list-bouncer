package config

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestLoadTargetFile_CloseError(t *testing.T) {
	prev := fileClose
	fileClose = mockFileCloseFail
	t.Cleanup(func() {
		fileClose = prev
	})

	targetFile := filepath.Join(t.TempDir(), "target.yaml")
	content := "cf_api_token: sample-tok\ncf_account_id: sample-acc\ncf_list_id: sample-list\n"
	if err := os.WriteFile(targetFile, []byte(content), 0o600); err != nil {
		t.Fatalf("write target file: %v", err)
	}

	_, err := loadTargetFile(targetFile)
	if err == nil || !strings.Contains(err.Error(), "close file") {
		t.Fatalf("expected close error, got %v", err)
	}
}

func TestLoadTargetFile_NonExistent(t *testing.T) {
	if _, err := loadTargetFile("/nonexistent/target/path.yaml"); err == nil {
		t.Fatal("expected error for nonexistent target file, got nil")
	}
}

func TestApplyTargetList_EmptyAndErrors(t *testing.T) {
	var target TargetConfig
	if err := applyTargetList(&target, "allowed_origins", nil); err != nil {
		t.Fatalf("applyTargetList() on nil slice error = %v, want nil", err)
	}

	err := applyTargetList(&target, "unknown_list_key", nil)
	if !errors.Is(err, ErrInvalidValue) {
		t.Fatalf("applyTargetList() unknown key error = %v, want ErrInvalidValue", err)
	}

	err = applyTargetList(&target, "allowed_origins", []string{"${UNSET_ORIGIN_SPECIFIC}"})
	if !errors.Is(err, ErrUnsetEnvironmentVariable) {
		t.Fatalf("applyTargetList() error = %v, want ErrUnsetEnvironmentVariable", err)
	}
}

func TestApplyTargetScalar_ExpandEnvError(t *testing.T) {
	var target TargetConfig
	err := applyTargetScalar(&target, "cf_api_token", "${UNSET_SCALAR_SPECIFIC}")
	if !errors.Is(err, ErrUnsetEnvironmentVariable) {
		t.Fatalf("applyTargetScalar() error = %v, want ErrUnsetEnvironmentVariable", err)
	}
}

func TestParseMaxListItems(t *testing.T) {
	tests := []struct {
		name    string
		input   string
		want    int
		wantErr bool
	}{
		{name: "zero unlimited", input: "0", want: 0},
		{name: "positive with spaces", input: " 10000 ", want: 10000},
		{name: "negative rejected", input: "-5", wantErr: true},
		{name: "non-numeric rejected", input: "ten", wantErr: true},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := parseMaxListItems(tc.input)
			if (err != nil) != tc.wantErr {
				t.Fatalf("parseMaxListItems(%q) error = %v, wantErr %v", tc.input, err, tc.wantErr)
			}
			if !tc.wantErr && got != tc.want {
				t.Fatalf("parseMaxListItems(%q) = %d, want %d", tc.input, got, tc.want)
			}
		})
	}
}

func TestParseBool(t *testing.T) {
	tests := []struct {
		name    string
		input   string
		want    bool
		wantErr bool
	}{
		{name: "true", input: " true ", want: true},
		{name: "false", input: "false", want: false},
		{name: "one", input: "1", want: true},
		{name: "zero", input: "0", want: false},
		{name: "invalid", input: "yes", wantErr: true},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := parseBool(tc.input)
			if (err != nil) != tc.wantErr {
				t.Fatalf("parseBool(%q) error = %v, wantErr %v", tc.input, err, tc.wantErr)
			}
			if !tc.wantErr && got != tc.want {
				t.Fatalf("parseBool(%q) = %v, want %v", tc.input, got, tc.want)
			}
		})
	}
}

func TestIsValidIdentifier(t *testing.T) {
	tests := []struct {
		input string
		want  bool
	}{
		{input: "", want: false},
		{input: "acc_123-ABC", want: true},
		{input: "acc/bad", want: false},
		{input: "acc..bad", want: false},
		{input: "acc bad", want: false},
	}

	for _, tc := range tests {
		if got := isValidIdentifier(tc.input); got != tc.want {
			t.Errorf("isValidIdentifier(%q) = %v, want %v", tc.input, got, tc.want)
		}
	}
}
