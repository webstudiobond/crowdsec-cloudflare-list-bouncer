package config_test

import (
	"errors"
	"log/slog"
	"path/filepath"
	"testing"
	"time"

	"github.com/webstudiobond/crowdsec-cloudflare-list-bouncer/internal/config"
)

func TestLoad(t *testing.T) {
	tempDir := t.TempDir()
	targetsDir := makeTargetsDir(t, tempDir, "cf-targets")

	validTargetContent := `
name: target-alpha
cf_api_token: dummy_cf_token
cf_account_id: dummy_acc_id
cf_list_id: dummy_list_id
cf_comment_prefix: custom_cs
allowed_origins:
  - crowdsec
  - cscli
allowed_decision_types:
  - ban
`
	writeFile(t, filepath.Join(targetsDir, "target.yaml"), validTargetContent)

	mainConfigContent := `
api_url: http://127.0.0.1:8080
api_key: dummy_lapi_key
poll_interval: 5s
log_level: debug
log_type: json
targets_dir: ` + targetsDir + `
`
	mainConfigFile := filepath.Join(tempDir, "main_config.yaml")
	writeFile(t, mainConfigFile, mainConfigContent)

	cfg, err := config.Load(mainConfigFile)
	if err != nil {
		t.Fatalf("unexpected Load error: %v", err)
	}

	if cfg.APIURL != "http://127.0.0.1:8080/" {
		t.Errorf("APIURL = %q, want %q", cfg.APIURL, "http://127.0.0.1:8080/")
	}
	if cfg.APIKey != "dummy_lapi_key" {
		t.Errorf("APIKey = %q, want dummy_lapi_key", cfg.APIKey)
	}
	if cfg.PollInterval != 5*time.Second {
		t.Errorf("PollInterval = %v, want 5s", cfg.PollInterval)
	}
	if cfg.LogLevel != slog.LevelDebug {
		t.Errorf("LogLevel = %v, want debug", cfg.LogLevel)
	}
	if cfg.LogType != "json" {
		t.Errorf("LogType = %q, want json", cfg.LogType)
	}
	if cfg.MaxResponseBodyBytes != 16*1024*1024 {
		t.Errorf("MaxResponseBodyBytes = %d, want %d", cfg.MaxResponseBodyBytes, 16*1024*1024)
	}
	if len(cfg.Targets) != 1 {
		t.Fatalf("expected 1 target, got %d", len(cfg.Targets))
	}

	target := &cfg.Targets[0]
	if target.Name != "target-alpha" {
		t.Errorf("target Name = %q, want target-alpha", target.Name)
	}
	if target.CFCommentPrefix != "custom_cs" {
		t.Errorf("target CFCommentPrefix = %q, want custom_cs", target.CFCommentPrefix)
	}
	if _, ok := target.AllowedOriginsSet["crowdsec"]; !ok {
		t.Errorf("expected crowdsec in AllowedOriginsSet")
	}
	if _, ok := target.AllowedDecisionTypesSet["ban"]; !ok {
		t.Errorf("expected ban in AllowedDecisionTypesSet")
	}
}

func TestLoadValidationErrors(t *testing.T) {
	tests := []struct {
		wantErr     error
		name        string
		mainContent string
		targetData  string
	}{
		{
			name:        "missing api key",
			mainContent: "api_url: http://127.0.0.1:8080\npoll_interval: 10s\n",
			wantErr:     config.ErrMissingRequiredField,
		},
		{
			name:        "api url missing scheme",
			mainContent: "api_url: 127.0.0.1:8080\napi_key: dummy_key\n",
			wantErr:     config.ErrInvalidValue,
		},
		{
			name:        "api url unsupported scheme",
			mainContent: "api_url: ftp://lapi.example.com/\napi_key: dummy_key\n",
			wantErr:     config.ErrInvalidValue,
		},
		{
			name:        "api url missing host",
			mainContent: "api_url: https:///path\napi_key: dummy_key\n",
			wantErr:     config.ErrInvalidValue,
		},
		{
			name:        "api key contains control char",
			mainContent: "api_key: \"bad\x00key\"\n",
			wantErr:     config.ErrInvalidValue,
		},
		{
			name:        "invalid poll interval",
			mainContent: "poll_interval: invalid_duration\n",
			wantErr:     config.ErrInvalidValue,
		},
		{
			name:        "zero poll interval",
			mainContent: "poll_interval: 0s\n",
			wantErr:     config.ErrInvalidValue,
		},
		{
			name:        "negative poll interval",
			mainContent: "poll_interval: -5s\n",
			wantErr:     config.ErrInvalidValue,
		},
		{
			name:        "invalid log level",
			mainContent: "log_level: verbose_unsupported\n",
			wantErr:     config.ErrInvalidValue,
		},
		{
			name:        "invalid log type",
			mainContent: "log_type: xml\n",
			wantErr:     config.ErrInvalidValue,
		},
		{
			name:        "invalid max response body mb non-numeric",
			mainContent: "max_response_body_mb: invalid_number\n",
			wantErr:     config.ErrInvalidValue,
		},
		{
			name:        "invalid max response body mb below minimum",
			mainContent: "max_response_body_mb: 15\n",
			wantErr:     config.ErrInvalidValue,
		},
		{
			name:        "invalid max response body mb above maximum",
			mainContent: "max_response_body_mb: 1024\n",
			wantErr:     config.ErrInvalidValue,
		},
		{
			name:        "unknown main scalar key",
			mainContent: "unknown_option: true\n",
			wantErr:     config.ErrInvalidValue,
		},
		{
			name:        "unexpected list in main config",
			mainContent: "unexpected_list:\n  - item\n",
			wantErr:     config.ErrInvalidValue,
		},
		{
			name:        "unset environment variable",
			mainContent: "api_key: ${UNSET_TEST_VAR_XYZ}\n",
			wantErr:     config.ErrUnsetEnvironmentVariable,
		},
		{
			name:        "main config syntax error",
			mainContent: "main_broken_line_without_colon\n",
			wantErr:     config.ErrInvalidLine,
		},
		{
			name:       "target missing cf_account_id",
			targetData: "cf_api_token: incomplete_token\n",
			wantErr:    config.ErrMissingRequiredField,
		},
		{
			name:       "target missing cf_api_token",
			targetData: "cf_account_id: valid_acc\ncf_list_id: valid_list\n",
			wantErr:    config.ErrMissingRequiredField,
		},
		{
			name:       "target missing cf_list_id",
			targetData: "cf_api_token: valid_tok\ncf_account_id: valid_acc\n",
			wantErr:    config.ErrMissingRequiredField,
		},
		{
			name:       "target syntax error",
			targetData: "target_broken_line_without_colon\n",
			wantErr:    config.ErrInvalidLine,
		},
		{
			name:       "target scalar unset env var",
			targetData: "cf_api_token: ${MISSING_CF_TOKEN}\ncf_account_id: valid_acc\ncf_list_id: valid_list\n",
			wantErr:    config.ErrUnsetEnvironmentVariable,
		},
		{
			name:       "target list unset env var",
			targetData: "cf_api_token: valid_tok\ncf_account_id: valid_acc\ncf_list_id: valid_list\nallowed_origins:\n  - ${MISSING_CF_ORIGIN}\n",
			wantErr:    config.ErrUnsetEnvironmentVariable,
		},
		{
			name:       "target api token control char",
			targetData: "cf_api_token: \"bad\rtok\"\ncf_account_id: valid_acc\ncf_list_id: valid_list\n",
			wantErr:    config.ErrInvalidValue,
		},
		{
			name:       "target invalid account id",
			targetData: "cf_api_token: valid_tok\ncf_account_id: acc/../bad\ncf_list_id: valid_list\n",
			wantErr:    config.ErrInvalidValue,
		},
		{
			name:       "target invalid list id",
			targetData: "cf_api_token: valid_tok\ncf_account_id: valid_acc\ncf_list_id: list/bad\n",
			wantErr:    config.ErrInvalidValue,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			tempDir := t.TempDir()
			targetsDir := makeTargetsDir(t, tempDir, "validation-targets")

			if tc.targetData == "" {
				writeValidTarget(t, targetsDir, "target.yaml", "")
			} else {
				writeFile(t, filepath.Join(targetsDir, "target.yaml"), tc.targetData)
			}

			mainContent := tc.mainContent
			if mainContent == "" {
				mainContent = "api_key: key\n"
			}
			mainContent += "targets_dir: " + targetsDir + "\n"
			mainConfigFile := filepath.Join(tempDir, "val_config.yaml")
			writeFile(t, mainConfigFile, mainContent)

			_, err := config.Load(mainConfigFile)
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("Load() error = %v, want %v", err, tc.wantErr)
			}
		})
	}
}

func TestDirectEnvOverrides(t *testing.T) {
	tempDir := t.TempDir()
	targetsDir := makeTargetsDir(t, tempDir, "env-targets")
	writeValidTarget(t, targetsDir, "test.yaml", "")

	mainContent := `
api_url: http://127.0.0.1:8080/
api_key: initial_key
poll_interval: 30s
log_level: info
log_type: text
targets_dir: ` + targetsDir + `
`
	mainConfigFile := filepath.Join(tempDir, "override_config.yaml")
	writeFile(t, mainConfigFile, mainContent)

	t.Run("valid env overrides apply", func(t *testing.T) {
		t.Setenv("CS_LAPI_URL", "http://192.0.2.10:8080")
		t.Setenv("CS_LAPI_KEY", "overridden_key")
		t.Setenv("POLL_INTERVAL", "2s")
		t.Setenv("LOG_LEVEL", "warn")
		t.Setenv("LOG_TYPE", "json")

		cfg, err := config.Load(mainConfigFile)
		if err != nil {
			t.Fatalf("unexpected Load error: %v", err)
		}

		if cfg.APIURL != "http://192.0.2.10:8080/" {
			t.Errorf("APIURL = %q, want http://192.0.2.10:8080/", cfg.APIURL)
		}
		if cfg.APIKey != "overridden_key" {
			t.Errorf("APIKey = %q, want overridden_key", cfg.APIKey)
		}
		if cfg.PollInterval != 2*time.Second {
			t.Errorf("PollInterval = %v, want 2s", cfg.PollInterval)
		}
		if cfg.LogLevel != slog.LevelWarn {
			t.Errorf("LogLevel = %v, want warn", cfg.LogLevel)
		}
		if cfg.LogType != "json" {
			t.Errorf("LogType = %q, want json", cfg.LogType)
		}
	})

	t.Run("invalid scalar env overrides fail closed", func(t *testing.T) {
		cases := []struct {
			name   string
			envKey string
			envVal string
		}{
			{name: "invalid poll interval", envKey: "POLL_INTERVAL", envVal: "0s"},
			{name: "invalid log level", envKey: "LOG_LEVEL", envVal: "bad-level"},
			{name: "invalid log type", envKey: "LOG_TYPE", envVal: "bad-type"},
			{name: "invalid lapi url", envKey: "CS_LAPI_URL", envVal: "ftp://lapi.example.com/"},
			{name: "lapi url with control char", envKey: "CS_LAPI_URL", envVal: "https://lapi.example.com/\x07path"},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				t.Setenv(tc.envKey, tc.envVal)
				if _, err := config.Load(mainConfigFile); !errors.Is(err, config.ErrInvalidValue) {
					t.Fatalf("Load() error = %v, want ErrInvalidValue", err)
				}
			})
		}
	})
}

func TestLoad_NonExistentFile(t *testing.T) {
	missingFile := filepath.Join(t.TempDir(), "does-not-exist.yaml")
	if _, err := config.Load(missingFile); err == nil {
		t.Fatal("expected error for nonexistent config file, got nil")
	}
}

func TestSecretFileSupport(t *testing.T) {
	tempDir := t.TempDir()
	targetsDir := makeTargetsDir(t, tempDir, "secret-targets")

	keyFile := filepath.Join(tempDir, "lapi_key.txt")
	writeFile(t, keyFile, "  secret_lapi_key_from_file\n\n")
	tokenFile := filepath.Join(tempDir, "cf_token.txt")
	writeFile(t, tokenFile, "cf_token_from_file\r\n")
	accFile := filepath.Join(tempDir, "cf_acc.txt")
	writeFile(t, accFile, "cf_acc_from_file\n")
	listFile := filepath.Join(tempDir, "cf_list.txt")
	writeFile(t, listFile, "cf_list_from_file")

	targetContent := `
cf_api_token: ${CF_API_TOKEN}
cf_account_id: ${CF_ACCOUNT_ID}
cf_list_id: ${CF_BAN_LIST_ID}
`
	writeFile(t, filepath.Join(targetsDir, "secret_target.yaml"), targetContent)

	mainConfigFile := filepath.Join(tempDir, "secret_config.yaml")
	writeFile(t, mainConfigFile, "api_url: http://127.0.0.1:8080/\napi_key: ${CS_LAPI_KEY}\ntargets_dir: "+targetsDir+"\n")

	t.Setenv("CS_LAPI_KEY_FILE", keyFile)
	t.Setenv("CF_API_TOKEN_FILE", tokenFile)
	t.Setenv("CF_ACCOUNT_ID_FILE", accFile)
	t.Setenv("CF_BAN_LIST_ID_FILE", listFile)

	cfg, err := config.Load(mainConfigFile)
	if err != nil {
		t.Fatalf("unexpected Load error with secret files: %v", err)
	}
	if cfg.APIKey != "secret_lapi_key_from_file" {
		t.Errorf("APIKey = %q, want secret_lapi_key_from_file", cfg.APIKey)
	}
	if cfg.Targets[0].CFApiToken != "cf_token_from_file" || cfg.Targets[0].CFAccountID != "cf_acc_from_file" || cfg.Targets[0].CFListID != "cf_list_from_file" {
		t.Errorf("unexpected target secrets: %+v", cfg.Targets[0])
	}

	t.Setenv("CS_LAPI_KEY_FILE", filepath.Join(tempDir, "missing-key.txt"))
	if _, err := config.Load(mainConfigFile); !errors.Is(err, config.ErrInvalidValue) {
		t.Errorf("expected ErrInvalidValue for missing CS_LAPI_KEY_FILE, got %v", err)
	}

	t.Setenv("CS_LAPI_KEY_FILE", keyFile)
	t.Setenv("CS_LAPI_URL_FILE", filepath.Join(tempDir, "missing-url.txt"))
	if _, err := config.Load(mainConfigFile); !errors.Is(err, config.ErrInvalidValue) {
		t.Errorf("expected ErrInvalidValue for missing CS_LAPI_URL_FILE, got %v", err)
	}
}

func TestLoad_DirectEnvSecretFileFailure(t *testing.T) {
	tempDir := t.TempDir()
	targetsDir := makeTargetsDir(t, tempDir, "direct-secret-targets")
	writeValidTarget(t, targetsDir, "target.yaml", "")

	mainConfigFile := filepath.Join(tempDir, "direct_secret.yaml")
	writeFile(t, mainConfigFile, "api_url: http://127.0.0.1:8080/\napi_key: inline_key\ntargets_dir: "+targetsDir+"\n")

	t.Setenv("CS_LAPI_KEY_FILE", filepath.Join(tempDir, "unreadable-key.txt"))
	if _, err := config.Load(mainConfigFile); !errors.Is(err, config.ErrInvalidValue) {
		t.Fatalf("expected ErrInvalidValue when CS_LAPI_KEY_FILE is unreadable, got %v", err)
	}
}

func TestLoad_MaxResponseBodyMB(t *testing.T) {
	tempDir := t.TempDir()
	targetsDir := makeTargetsDir(t, tempDir, "mb-targets")
	writeValidTarget(t, targetsDir, "target.yaml", "name: target-mb\n")

	tests := []struct {
		name      string
		yamlMB    string
		envMB     string
		wantBytes int64
		wantErr   bool
	}{
		{name: "default when unset", wantBytes: 16 * 1024 * 1024},
		{name: "configured in yaml", yamlMB: "32", wantBytes: 32 * 1024 * 1024},
		{name: "env overrides yaml", yamlMB: "32", envMB: "64", wantBytes: 64 * 1024 * 1024},
		{name: "invalid env fails closed", yamlMB: "32", envMB: "not-a-number", wantErr: true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			mainContent := "api_url: http://127.0.0.1:8080\napi_key: dummy_key\ntargets_dir: " + targetsDir + "\n"
			if tt.yamlMB != "" {
				mainContent += "max_response_body_mb: " + tt.yamlMB + "\n"
			}
			cfgFile := filepath.Join(tempDir, tt.name+".yaml")
			writeFile(t, cfgFile, mainContent)

			t.Setenv("MAX_RESPONSE_BODY_MB", tt.envMB)

			cfg, err := config.Load(cfgFile)
			if tt.wantErr {
				if !errors.Is(err, config.ErrInvalidValue) {
					t.Fatalf("Load() error = %v, want ErrInvalidValue", err)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected Load error: %v", err)
			}
			if cfg.MaxResponseBodyBytes != tt.wantBytes {
				t.Errorf("MaxResponseBodyBytes = %d, want %d", cfg.MaxResponseBodyBytes, tt.wantBytes)
			}
		})
	}
}
