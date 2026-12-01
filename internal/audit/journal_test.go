package audit

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/kasperdi/SPHINCSPLUS-golang/internal/container"
)

func TestJournal(t *testing.T) {

	path := filepath.Join(
		t.TempDir(), "audit.jsonl",
	)

	journal, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}

	defer journal.Close()

	var id container.KeyID
	id[0] = 0x11
	id[31] = 0xFF

	t.Run("AppendEvents", func(t *testing.T) {

		err := journal.Append(
			OpKeygen,
			ResultSuccess,
			ReasonNone,
			&id,
			500*time.Millisecond,
		)
		if err != nil {
			t.Fatal(err)
		}

		err = journal.Append(
			OpSign,
			ResultDenied,
			ReasonAuthentication,
			nil,
			450*time.Millisecond,
		)
		if err != nil {
			t.Fatal(err)
		}

		err = journal.Append(
			OpVerify,
			ResultInvalid,
			ReasonInvalidSig,
			&id,
			60*time.Millisecond,
		)
		if err != nil {
			t.Fatal(err)
		}
	})

	t.Run("VerifyChain", func(t *testing.T) {

		entries, err := ReadAll(path)
		if err != nil {
			t.Fatal(err)
		}

		if len(entries) != 3 {
			t.Fatal("unexpected entry count")
		}

		if entries[0].PrevHash != zeroHash() {
			t.Fatal("invalid initial hash")
		}

		for i := 1; i < len(entries); i++ {

			if entries[i].PrevHash != entries[i-1].Hash {
				t.Fatal("broken hash chain")
			}

			if entries[i].Sequence != uint64(i+1) {
				t.Fatal("invalid sequence number")
			}
		}
	})

	t.Run("InvalidOperation", func(t *testing.T) {

		err := journal.Append(
			"unknown_operation",
			ResultSuccess,
			ReasonNone,
			nil,
			time.Second,
		)

		if err == nil {
			t.Fatal("invalid operation accepted")
		}
	})

	t.Run("InvalidReason", func(t *testing.T) {

		err := journal.Append(
			OpSign,
			ResultError,
			"arbitrary message",
			nil,
			time.Second,
		)

		if err == nil {
			t.Fatal("arbitrary error text accepted")
		}
	})

	t.Run("ReopenJournal", func(t *testing.T) {

		if err := journal.Close(); err != nil {
			t.Fatal(err)
		}

		reopened, err := Open(path)
		if err != nil {
			t.Fatal(err)
		}

		defer reopened.Close()

		err = reopened.Append(
			OpTrustImport,
			ResultSuccess,
			ReasonNone,
			&id,
			time.Millisecond,
		)
		if err != nil {
			t.Fatal(err)
		}

		entries, err := ReadAll(path)
		if err != nil {
			t.Fatal(err)
		}

		if len(entries) != 4 {
			t.Fatal("unexpected entry count")
		}

		if entries[3].Sequence != 4 {
			t.Fatal("sequence was not restored")
		}

		if entries[3].PrevHash != entries[2].Hash {
			t.Fatal("previous hash was not restored")
		}
	})
}

func TestJournalTampering(t *testing.T) {

	path := filepath.Join(
		t.TempDir(), "audit.jsonl",
	)

	journal, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}

	for i := 0; i < 3; i++ {

		err := journal.Append(
			OpSign,
			ResultSuccess,
			ReasonNone,
			nil,
			time.Second,
		)
		if err != nil {
			journal.Close()
			t.Fatal(err)
		}
	}

	if err := journal.Close(); err != nil {
		t.Fatal(err)
	}

	original, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}

	lines := bytes.Split(
		original[:len(original)-1],
		[]byte{'\n'},
	)

	tests := []struct {
		name string
		data []byte
	}{
		{
			"ModifiedRecord",
			bytes.Replace(
				original,
				[]byte(`"result":"success"`),
				[]byte(`"result":"denied"`),
				1,
			),
		},
		{
			"RemovedMiddleRecord",
			bytes.Join(
				[][]byte{lines[0], lines[2], {}},
				[]byte{'\n'},
			),
		},
		{
			"ReorderedRecords",
			bytes.Join(
				[][]byte{
					lines[1], lines[0], lines[2], {},
				},
				[]byte{'\n'},
			),
		},
		{
			"TruncatedRecord",
			original[:len(original)-10],
		},
	}

	for _, tc := range tests {

		t.Run(tc.name, func(t *testing.T) {

			modifiedPath := filepath.Join(
				t.TempDir(), "modified.jsonl",
			)

			if err := os.WriteFile(
				modifiedPath, tc.data, 0600,
			); err != nil {
				t.Fatal(err)
			}

			_, err := ReadAll(modifiedPath)

			if !errors.Is(err, ErrIntegrity) {
				t.Fatal("journal tampering not detected")
			}

			// Повреждённый журнал нельзя
			// открыть для продолжения записи.
			reopened, err := Open(modifiedPath)

			if reopened != nil {
				reopened.Close()
			}

			if !errors.Is(err, ErrIntegrity) {
				t.Fatal("damaged journal accepted")
			}
		})
	}
}

func TestConcurrentAppend(t *testing.T) {

	path := filepath.Join(
		t.TempDir(), "audit.jsonl",
	)

	journal, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}

	defer journal.Close()

	const count = 20

	var wg sync.WaitGroup

	for i := 0; i < count; i++ {

		wg.Add(1)

		go func() {

			defer wg.Done()

			err := journal.Append(
				OpVerify,
				ResultSuccess,
				ReasonNone,
				nil,
				time.Millisecond,
			)

			if err != nil {
				t.Error(err)
			}
		}()
	}

	wg.Wait()

	entries, err := ReadAll(path)
	if err != nil {
		t.Fatal(err)
	}

	if len(entries) != count {
		t.Fatalf(
			"expected %d entries, got %d",
			count, len(entries),
		)
	}
}

func TestExclusiveOpen(t *testing.T) {

	path := filepath.Join(
		t.TempDir(), "audit.jsonl",
	)

	first, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}

	defer first.Close()

	second, err := Open(path)

	if second != nil {
		second.Close()
	}

	if !errors.Is(err, ErrJournalBusy) {
		t.Fatal("second journal instance was not rejected")
	}

	if err := first.Close(); err != nil {
		t.Fatal(err)
	}

	reopened, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}

	defer reopened.Close()
}

func TestCheckReady(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	j, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer j.Close()
	if err := j.CheckReady(); err != nil {
		t.Fatal(err)
	}
	// Model capacity exhaustion without generating tens of thousands of events.
	j.size = MaxJournalSize - maxEntrySize + 1
	if err := j.CheckReady(); !errors.Is(err, ErrJournalFull) {
		t.Fatalf("expected full journal: %v", err)
	}
	j.size = 0
	if err := os.WriteFile(path, []byte("external change"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := j.CheckReady(); !errors.Is(err, ErrIntegrity) {
		t.Fatalf("expected external size change: %v", err)
	}
	if err := j.Close(); err != nil {
		t.Fatal(err)
	}
	if err := j.CheckReady(); err == nil {
		t.Fatal("closed journal accepted")
	}
}
