package appdata

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func TestPaths(t *testing.T) {
	base := t.TempDir()
	p, err := fromBase(base)
	if err != nil {
		t.Fatal(err)
	}
	if p.Root != filepath.Join(base, "SPX-Streebog-V6") || p.Journal != filepath.Join(p.Root, "logs", "audit.jsonl") || p.Trusted != filepath.Join(p.Root, "trusted") {
		t.Fatalf("unexpected paths: %+v", p)
	}
	if _, err := os.Stat(p.Root); !os.IsNotExist(err) {
		t.Fatalf("Resolve must not create data directory: %v", err)
	}
	for _, bad := range []string{"", "relative"} {
		if _, err := fromBase(bad); err == nil {
			t.Fatalf("accepted %q", bad)
		}
	}
}

func TestResolve(t *testing.T) {
	base := t.TempDir()
	switch runtime.GOOS {
	case "windows":
		t.Setenv("LOCALAPPDATA", base)
	case "darwin":
		t.Setenv("HOME", base)
		base = filepath.Join(base, "Library", "Application Support")
	default:
		t.Setenv("XDG_CONFIG_HOME", base)
	}
	want, err := fromBase(base)
	if err != nil {
		t.Fatal(err)
	}
	got, err := Resolve()
	if err != nil || got != want {
		t.Fatalf("Resolve = %+v, %v; want %+v", got, err, want)
	}
}
