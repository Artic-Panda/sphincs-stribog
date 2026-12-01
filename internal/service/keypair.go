package service

import (
	"errors"
	"fmt"
	"github.com/kasperdi/SPHINCSPLUS-golang/internal/documents"
	"os"
)

// checkNewKeyPaths rejects existing files, including dangling links, before generation.
func checkNewKeyPaths(paths ...string) error {
	for _, path := range paths {
		if _, err := os.Lstat(path); err == nil {
			return &os.PathError{Op: "create", Path: path, Err: os.ErrExist}
		} else if !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	return nil
}

// saveKeyPair never overwrites an existing file. If the second write fails,
// remove only the public file created by this call. Not crash-atomic;
// assumes the output directory is controlled by the user.
func saveKeyPair(publicPath, privatePath string, publicData, privateData []byte) error {
	if err := checkNewKeyPaths(publicPath, privatePath); err != nil {
		return err
	}
	if err := documents.WriteNew(publicPath, publicData); err != nil {
		return fmt.Errorf("save public key: %w", err)
	}
	if err := documents.WriteNew(privatePath, privateData); err != nil {
		if cleanup := os.Remove(publicPath); cleanup != nil {
			return errors.Join(fmt.Errorf("save private key: %w", err), fmt.Errorf("public key may remain: %w", cleanup))
		}
		return fmt.Errorf("save private key (public file rolled back): %w", err)
	}
	return nil
}
