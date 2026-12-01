package service

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestSaveKeyPair(t *testing.T) {
	t.Run("ExistingPrivatePreserved", func(t *testing.T) {
		dir := t.TempDir()
		pub, priv := filepath.Join(dir, "user.spxpub"), filepath.Join(dir, "user.spxkey")
		original := []byte("existing private container")
		if err := os.WriteFile(priv, original, 0600); err != nil {
			t.Fatal(err)
		}
		if err := saveKeyPair(pub, priv, []byte("new public"), []byte("new private")); !errors.Is(err, os.ErrExist) {
			t.Fatalf("unexpected error: %v", err)
		}
		if _, err := os.Stat(pub); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("public file should not exist: %v", err)
		}
		got, err := os.ReadFile(priv)
		if err != nil || !bytes.Equal(got, original) {
			t.Fatalf("private file changed: %v", err)
		}
	})
	t.Run("ExistingPublicPreserved", func(t *testing.T) {
		dir := t.TempDir()
		pub, priv := filepath.Join(dir, "user.spxpub"), filepath.Join(dir, "user.spxkey")
		original := []byte("existing public container")
		if err := os.WriteFile(pub, original, 0600); err != nil {
			t.Fatal(err)
		}
		if err := saveKeyPair(pub, priv, []byte("new public"), []byte("new private")); !errors.Is(err, os.ErrExist) {
			t.Fatalf("unexpected error: %v", err)
		}
		got, err := os.ReadFile(pub)
		if err != nil || !bytes.Equal(got, original) {
			t.Fatalf("public file changed: %v", err)
		}
		if _, err := os.Stat(priv); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("private file should not exist: %v", err)
		}
	})
	t.Run("SecondWriteFailureRollsBack", func(t *testing.T) {
		dir := t.TempDir()
		pub := filepath.Join(dir, "user.spxpub")
		priv := filepath.Join(dir, "missing-dir", "user.spxkey")
		if err := saveKeyPair(pub, priv, []byte("public"), []byte("private")); err == nil {
			t.Fatal("expected second write failure")
		}
		if _, err := os.Stat(pub); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("public file not rolled back: %v", err)
		}
	})
}
