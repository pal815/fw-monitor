package browserext

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func TestExtractTo(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "browser-ext")
	if err := ExtractTo(dir); err != nil {
		t.Fatalf("ExtractTo failed: %v", err)
	}

	expected := []string{"manifest.json", "background.js", "popup.html", "popup.js"}
	for _, name := range expected {
		p := filepath.Join(dir, name)
		info, err := os.Stat(p)
		if err != nil || info.Size() == 0 {
			t.Fatalf("expected non-empty file %s: err=%v", name, err)
		}
	}

	raw, err := os.ReadFile(filepath.Join(dir, "manifest.json"))
	if err != nil {
		t.Fatalf("read manifest.json: %v", err)
	}
	var mf map[string]any
	if err := json.Unmarshal(raw, &mf); err != nil {
		t.Fatalf("invalid manifest.json: %v", err)
	}
	if mf["manifest_version"] != float64(3) {
		t.Fatalf("expected manifest_version 3, got %v", mf["manifest_version"])
	}
}
