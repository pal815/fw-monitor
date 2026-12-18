package browserext

import (
	"embed"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
)

//go:embed files/*
var embeddedFiles embed.FS

// ExtractTo writes the embedded Manifest V3 browser extension files into destDir.
func ExtractTo(destDir string) error {
	if err := os.MkdirAll(destDir, 0o755); err != nil {
		return fmt.Errorf("create extension dir: %w", err)
	}
	entries, err := fs.ReadDir(embeddedFiles, "files")
	if err != nil {
		return fmt.Errorf("read embedded files: %w", err)
	}
	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		data, err := embeddedFiles.ReadFile("files/" + entry.Name())
		if err != nil {
			return fmt.Errorf("read %s: %w", entry.Name(), err)
		}
		target := filepath.Join(destDir, entry.Name())
		if err := os.WriteFile(target, data, 0o644); err != nil {
			return fmt.Errorf("write %s: %w", target, err)
		}
	}
	return nil
}
