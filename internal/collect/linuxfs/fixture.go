package linuxfs

import (
	"os"
	"path/filepath"
	"strings"
)

// Fixture builds a fake system tree for tests: files maps system paths to
// contents; a content starting with "->" creates a symbolic link.
func Fixture(root string, files map[string]string) error {
	for p, c := range files {
		full := filepath.Join(root, p)
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			return err
		}
		if strings.HasPrefix(c, "->") {
			if err := os.Symlink(strings.TrimPrefix(c, "->"), full); err != nil {
				return err
			}
			continue
		}
		if err := os.WriteFile(full, []byte(c), 0o644); err != nil {
			return err
		}
	}
	return nil
}
