package service

import (
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"github.com/kasperdi/SPHINCSPLUS-golang/internal/audit"
	"github.com/kasperdi/SPHINCSPLUS-golang/internal/container"
	"github.com/kasperdi/SPHINCSPLUS-golang/internal/truststore"
)

// TestFinalApplicationPerformance times the service lifecycle used by the GUI,
// including journal open/check/append/sync/close, but not GUI rendering.
// All files and credentials are synthetic and isolated in t.TempDir().
func TestFinalApplicationPerformance(t *testing.T) {
	if os.Getenv("SPX_RUN_APP_PERF") != "1" {
		t.Skip("Enable SPX_RUN_APP_PERF=1")
	}
	const rounds, workers = 10, 8
	if runtime.GOMAXPROCS(0) != workers {
		t.Fatalf("GOMAXPROCS must be %d", workers)
	}
	const password = "Synthetic-Test-Password-2026!"
	sizes := []int{100 * 1024, 1024 * 1024, 10 * 1024 * 1024, 30 * 1024 * 1024}
	dir := t.TempDir()
	journalPath := filepath.Join(dir, "audit.jsonl")
	trustPath := filepath.Join(dir, "trusted")
	// The directory, input file creation, and output validation are outside the timer.
	// Each measured action opens and closes its own audited service.
	measure := func(round int, operation string, size int, fn func(*AuditedService) error) {
		t.Helper()
		start := time.Now()
		err := func() (err error) {
			svc, err := OpenAudited(workers, journalPath)
			if err != nil {
				return err
			}
			defer func() { err = errors.Join(err, svc.Close()) }()
			return fn(svc)
		}()
		elapsed := time.Since(start)
		if err != nil {
			t.Fatalf("round %d %s %d: %v", round, operation, size, err)
		}
		fmt.Printf("%d,%s,%d,%d,true\n", round, operation, size, elapsed.Nanoseconds())
	}
	fmt.Printf("Workers=%d\nRounds=%d\n", workers, rounds)
	fmt.Println("round,operation,document_bytes,elapsed_ns,success")
	for round := 1; round <= rounds; round++ {
		base := filepath.Join(dir, fmt.Sprintf("key-%02d", round))
		measure(round, "keygen_auto_trust", 0, func(svc *AuditedService) error {
			id, err := svc.GenerateKeys(base, password)
			if err != nil {
				return err
			}
			store, err := truststore.New(trustPath)
			if err != nil {
				return err
			}
			return svc.ImportTrustedKey(base+".spxpub", id, store)
		})
		for i := range sizes {
			size := sizes[(i+round-1)%len(sizes)]
			docPath := filepath.Join(dir, fmt.Sprintf("doc-%02d-%d.bin", round, size))
			sigPath := docPath + ".spxsig"
			document := make([]byte, size)
			for j := range document {
				document[j] = byte(j % 251)
			}
			binary.BigEndian.PutUint64(document[:8], uint64(round))
			if err := os.WriteFile(docPath, document, 0600); err != nil {
				t.Fatal(err)
			}
			document = nil
			measure(round, "sign", size, func(svc *AuditedService) error {
				return svc.SignFile(docPath, base+".spxkey", sigPath, password)
			})
			info, err := os.Stat(sigPath)
			if err != nil {
				t.Fatal(err)
			}
			if info.Size() != int64(container.SignatureContainerSize) {
				t.Fatalf("unexpected signature container size: %d", info.Size())
			}
			measure(round, "verify_trusted", size, func(svc *AuditedService) error {
				store, err := truststore.New(trustPath)
				if err != nil {
					return err
				}
				valid, err := svc.VerifyTrustedFile(docPath, sigPath, store)
				if err != nil {
					return err
				}
				if !valid {
					return errors.New("signature verification failed")
				}
				return nil
			})
			// Deleting synthetic input/output files is not part of the measured action.
			if err := os.Remove(docPath); err != nil {
				t.Fatal(err)
			}
			if err := os.Remove(sigPath); err != nil {
				t.Fatal(err)
			}
		}
	}
	entries, err := audit.ReadAll(journalPath)
	if err != nil {
		t.Fatal(err)
	}
	expected := map[string]int{audit.OpKeygen: rounds, audit.OpTrustImport: rounds, audit.OpSign: rounds * len(sizes), audit.OpVerifyTrusted: rounds * len(sizes)}
	counts := make(map[string]int)
	for _, entry := range entries {
		if entry.Result != audit.ResultSuccess || entry.KeyID == "" {
			t.Fatalf("unexpected audit result at sequence %d", entry.Sequence)
		}
		counts[entry.Operation]++
	}
	if len(entries) != rounds*(2+2*len(sizes)) {
		t.Fatalf("unexpected journal entry count: %d", len(entries))
	}
	for operation, count := range expected {
		if counts[operation] != count {
			t.Fatalf("unexpected count for %s: %d", operation, counts[operation])
		}
	}
	fmt.Printf("MeasuredActions=%d\nAuditEntries=%d\nAuditIntegrity=PASS\n", rounds*(1+2*len(sizes)), len(entries))
}
