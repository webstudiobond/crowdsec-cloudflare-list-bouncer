package config

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestEnsureTrailingSlash(t *testing.T) {
	if got := ensureTrailingSlash("https://lapi.example.com"); got != "https://lapi.example.com/" {
		t.Fatalf("got %q, want trailing slash", got)
	}
	if got := ensureTrailingSlash("https://lapi.example.com/"); got != "https://lapi.example.com/" {
		t.Fatalf("got %q, want single trailing slash", got)
	}
}

func TestExpandEnv(t *testing.T) {
	t.Run("unclosed placeholder preserved", func(t *testing.T) {
		got, err := expandEnv("prefix_${UNCLOSED_VAR")
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if got != "prefix_${UNCLOSED_VAR" {
			t.Fatalf("got %q, want prefix_${UNCLOSED_VAR", got)
		}
	})

	t.Run("multiple placeholders expanded", func(t *testing.T) {
		t.Setenv("TEST_MULT_VAR_A", "first")
		t.Setenv("TEST_MULT_VAR_B", "second")
		got, err := expandEnv("${TEST_MULT_VAR_A}_${TEST_MULT_VAR_B}_end")
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if got != "first_second_end" {
			t.Fatalf("got %q, want first_second_end", got)
		}
	})

	t.Run("self-referencing variable terminates without loop", func(t *testing.T) {
		t.Setenv("TEST_SELF_REF", "${TEST_SELF_REF}")
		got, err := expandEnv("${TEST_SELF_REF}")
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if got != "${TEST_SELF_REF}" {
			t.Fatalf("got %q, want literal ${TEST_SELF_REF}", got)
		}
	})

	t.Run("substituted value is not re-expanded", func(t *testing.T) {
		t.Setenv("TEST_SECRET_B", "should-not-leak")
		t.Setenv("TEST_SECRET_A", "${TEST_SECRET_B}")
		got, err := expandEnv("token:${TEST_SECRET_A}")
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if got != "token:${TEST_SECRET_B}" {
			t.Fatalf("got %q, want literal token:${TEST_SECRET_B}", got)
		}
	})

	t.Run("empty placeholder rejected", func(t *testing.T) {
		if _, err := expandEnv("${}"); !errors.Is(err, ErrUnsetEnvironmentVariable) {
			t.Fatalf("error = %v, want ErrUnsetEnvironmentVariable", err)
		}
	})
}

func TestReadSecretFile(t *testing.T) {
	t.Run("trims whitespace", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "secret.txt")
		if err := os.WriteFile(path, []byte("  my-secret \n"), 0o600); err != nil {
			t.Fatalf("write secret file: %v", err)
		}
		got, err := readSecretFile(path, "MY_SECRET_FILE")
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if got != "my-secret" {
			t.Fatalf("got %q, want my-secret", got)
		}
	})

	t.Run("rejects oversized secret file", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "huge.txt")
		if err := os.WriteFile(path, []byte(strings.Repeat("x", maxSecretFileBytes+1)), 0o600); err != nil {
			t.Fatalf("write huge file: %v", err)
		}
		if _, err := readSecretFile(path, "HUGE_FILE"); err == nil || !strings.Contains(err.Error(), "exceeds") {
			t.Fatalf("expected size limit error, got %v", err)
		}
	})

	t.Run("rejects unreadable directory path", func(t *testing.T) {
		if _, err := readSecretFile(t.TempDir(), "DIR_SECRET_FILE"); err == nil || !strings.Contains(err.Error(), "read secret file") {
			t.Fatalf("expected read error for directory path, got %v", err)
		}
	})

	t.Run("propagates close error", func(t *testing.T) {
		prev := fileClose
		fileClose = mockFileCloseFail
		t.Cleanup(func() {
			fileClose = prev
		})

		path := filepath.Join(t.TempDir(), "close.txt")
		if err := os.WriteFile(path, []byte("secret"), 0o600); err != nil {
			t.Fatalf("write close file: %v", err)
		}
		if _, err := readSecretFile(path, "CLOSE_FILE"); err == nil || !strings.Contains(err.Error(), "close secret file") {
			t.Fatalf("expected close error, got %v", err)
		}
	})
}

func TestGetEnvOrSecretFile_TrimsAndSkipsWhitespace(t *testing.T) {
	t.Run("trims direct env value", func(t *testing.T) {
		t.Setenv("TEST_TRIM_ENV", "  trimmed-value \n")
		got, exists, err := getEnvOrSecretFile("TEST_TRIM_ENV")
		if err != nil || !exists || got != "trimmed-value" {
			t.Fatalf("got (%q, %v, %v), want (trimmed-value, true, nil)", got, exists, err)
		}
	})

	t.Run("whitespace-only env falls back to secret file", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "fallback.txt")
		if err := os.WriteFile(path, []byte("from-file"), 0o600); err != nil {
			t.Fatalf("write fallback file: %v", err)
		}
		t.Setenv("TEST_WS_ENV", "   \t ")
		t.Setenv("TEST_WS_ENV_FILE", path)
		got, exists, err := getEnvOrSecretFile("TEST_WS_ENV")
		if err != nil || !exists || got != "from-file" {
			t.Fatalf("got (%q, %v, %v), want (from-file, true, nil)", got, exists, err)
		}
	})
}

func TestHasControlChar(t *testing.T) {
	cases := []struct {
		input string
		want  bool
	}{
		{input: "clean-token_123", want: false},
		{input: "bad\ntoken", want: true},
		{input: "bad\x00token", want: true},
		{input: "bad\x7ftoken", want: true},
	}
	for _, tc := range cases {
		if got := hasControlChar(tc.input); got != tc.want {
			t.Errorf("hasControlChar(%q) = %v, want %v", tc.input, got, tc.want)
		}
	}
}
