// Package appdata centralizes the per-user application data paths.
package appdata

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
)

const appDir = "SPX-Streebog-V6" // Separate V4 and V6 trust stores and audit journals.

type Paths struct {
	Root    string
	Journal string
	Trusted string
}

// Resolve does not create directories or migrate data. Both UI and CLI use it.
func Resolve() (Paths, error) {
	var base string
	if runtime.GOOS == "windows" {
		base = os.Getenv("LOCALAPPDATA")
	} else {
		var err error
		base, err = os.UserConfigDir()
		if err != nil {
			return Paths{}, err
		}
	}
	return fromBase(base)
}

func fromBase(base string) (Paths, error) {
	if base == "" || !filepath.IsAbs(base) {
		return Paths{}, errors.New("application data directory must be an absolute path (check LOCALAPPDATA on Windows)")
	}
	root := filepath.Join(base, appDir)
	return Paths{Root: root, Journal: filepath.Join(root, "logs", "audit.jsonl"), Trusted: filepath.Join(root, "trusted")}, nil
}
