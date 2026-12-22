package main

import (
	"os"
	"path/filepath"
	"testing"
)

// The settings of a project count too when its manifest is named instead of
// its folder.
func TestConfigNextToManifest(t *testing.T) {
	t.Chdir(t.TempDir())
	if err := os.Mkdir("app", 0o755); err != nil {
		t.Fatal(err)
	}
	manifest := filepath.Join("app", "package.json")
	if err := os.WriteFile(manifest, []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	if cfg, err := loadConfig("", manifest); err != nil || cfg != nil {
		t.Fatalf("without a config: %v, %v", cfg, err)
	}
	want := filepath.Join("app", defaultConfigFiles[0])
	if err := os.WriteFile(want, []byte("fail-on: high\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if cfg, err := loadConfig("", manifest); err != nil || cfg == nil || cfg.path != want {
		t.Fatalf("with a config: %+v, %v", cfg, err)
	}
}
