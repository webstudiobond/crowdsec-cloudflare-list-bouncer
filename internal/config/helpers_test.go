package config_test

import (
	"os"
	"path/filepath"
	"testing"
)

func writeFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatalf("failed to write %s: %v", path, err)
	}
}

func makeTargetsDir(t *testing.T, parent, name string) string {
	t.Helper()
	dir := filepath.Join(parent, name)
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatalf("failed to create targets dir %s: %v", dir, err)
	}
	return dir
}

func writeValidTarget(t *testing.T, dir, filename, extra string) {
	t.Helper()
	content := "cf_api_token: valid_tok\ncf_account_id: valid_acc\ncf_list_id: valid_list\n" + extra
	writeFile(t, filepath.Join(dir, filename), content)
}
