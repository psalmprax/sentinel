package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestSecretsLoadFromFiles(t *testing.T) {
	path := filepath.Join(t.TempDir(), "core-key")
	if err := os.WriteFile(path, []byte("k-from-vault\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("CORE_API_KEY", "")
	t.Setenv("CORE_API_KEY_FILE", path)
	if err := loadSecretFiles(); err != nil || os.Getenv("CORE_API_KEY") != "k-from-vault" {
		t.Fatalf("got %q, %v", os.Getenv("CORE_API_KEY"), err)
	}
	if err := loadSecretFiles(); err == nil {
		t.Fatal("both set must be refused")
	}
	t.Setenv("CORE_API_KEY", "")
	t.Setenv("CORE_API_KEY_FILE", filepath.Join(t.TempDir(), "missing"))
	if err := loadSecretFiles(); err == nil {
		t.Fatal("a missing file must be refused")
	}
}
