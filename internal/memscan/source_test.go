package memscan_test

import (
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// No command of taciturn links the scanner: nothing but tests imports the
// package.
func TestOnlyTestsImportThePackage(t *testing.T) {
	t.Parallel()

	root := filepath.Join("..", "..")
	read := 0

	err := filepath.WalkDir(root, func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}

		if entry.IsDir() {
			if name := entry.Name(); path != root && (strings.HasPrefix(name, ".") || strings.HasPrefix(name, "_")) {
				return filepath.SkipDir
			}

			return nil
		}

		if !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}

		source, err := os.ReadFile(path)
		if err != nil {
			return err
		}

		read++

		if strings.Contains(string(source), `"github.com/forkcloser/taciturn/internal/memscan"`) {
			t.Errorf("%s imports the scanner, and is not a test", path)
		}

		return nil
	})
	if err != nil {
		t.Fatal(err)
	}

	if read < 20 {
		t.Fatalf("read %d Go files from %s: not the module", read, root)
	}
}
