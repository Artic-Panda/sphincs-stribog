package documents

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestFileOperations(t *testing.T) {

	dir := t.TempDir()

	path := filepath.Join(dir, "document.txt")

	original := []byte("Test document")

	t.Run("WriteNew", func(t *testing.T) {

		if err := WriteNew(path, original); err != nil {
			t.Fatal(err)
		}
	})

	t.Run("ReadFile", func(t *testing.T) {

		data, err := ReadLimited(path, 1024)
		if err != nil {
			t.Fatal(err)
		}

		if !bytes.Equal(data, original) {
			t.Fatal("file content mismatch")
		}
	})

	t.Run("PreventOverwrite", func(t *testing.T) {

		err := WriteNew(path, []byte("Modified"))

		if !errors.Is(err, os.ErrExist) {
			t.Fatal("existing file was not protected")
		}

		data, err := ReadLimited(path, 1024)
		if err != nil {
			t.Fatal(err)
		}

		if !bytes.Equal(data, original) {
			t.Fatal("original file was modified")
		}
	})

	t.Run("FileTooLarge", func(t *testing.T) {

		_, err := ReadLimited(path, 4)

		if !errors.Is(err, ErrFileTooLarge) {
			t.Fatal("oversized file accepted")
		}
	})

	t.Run("MissingFile", func(t *testing.T) {

		_, err := ReadLimited(
			filepath.Join(dir, "missing.txt"),
			1024,
		)

		if !errors.Is(err, os.ErrNotExist) {
			t.Fatal("missing file not detected")
		}
	})

	t.Run("DirectoryRejected", func(t *testing.T) {

		if _, err := ReadLimited(dir, 1024); err == nil {
			t.Fatal("directory accepted as file")
		}
	})
}
