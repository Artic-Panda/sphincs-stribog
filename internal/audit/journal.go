package audit

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/deckhouse/gogost/v6/gost34112012256"
	"github.com/kasperdi/SPHINCSPLUS-golang/internal/container"
)

const (
	MaxJournalSize = 16 * 1024 * 1024
	// Conservative upper bound for a canonical V1 entry, including LF.
	maxEntrySize = 1024

	OpKeygen        = "keygen"
	OpSign          = "sign"
	OpVerify        = "verify"
	OpVerifyTrusted = "verify_trusted"
	OpTrustImport   = "trust_import"
	OpTrustRemove   = "trust_remove"

	ResultSuccess = "success"
	ResultInvalid = "invalid"
	ResultDenied  = "denied"
	ResultError   = "error"

	ReasonNone           = ""
	ReasonAuthentication = "authentication"
	ReasonUntrustedKey   = "untrusted_key"
	ReasonInvalidSig     = "invalid_signature"
	ReasonKeyIDMismatch  = "key_id_mismatch"
	ReasonIO             = "io_error"
	ReasonInvalidInput   = "invalid_input"
	ReasonOther          = "other"

	hashDomain = "SPX-AUDIT-V1\x00"
)

var ErrIntegrity = errors.New(
	"journal integrity verification failed",
)

var ErrJournalFull = errors.New("journal size limit reached")

var ErrJournalBusy = errors.New(
	"journal is already open or lock file remains",
)

// EntryData содержит данные события,
// защищаемые хеш-цепочкой. KeyID identifies the key involved in the
// operation; for an unsuccessful trusted verification it is only a claim
// from the signature container, not proof of the signer’s identity.
type EntryData struct {
	Sequence   uint64 `json:"sequence"`
	Timestamp  string `json:"timestamp"`
	Operation  string `json:"operation"`
	Result     string `json:"result"`
	KeyID      string `json:"key_id,omitempty"`
	DurationMS int64  `json:"duration_ms"`
	Reason     string `json:"reason,omitempty"`
	PrevHash   string `json:"prev_hash"`
}

// Entry представляет полную запись журнала.
type Entry struct {
	EntryData
	Hash string `json:"hash"`
}

// Journal представляет журнал событий.
// Предназначен для использования одним процессом.
type Journal struct {
	mu       sync.Mutex
	file     *os.File
	sequence uint64
	lastHash string
	size     int
	broken   bool
	lockFile *os.File
}

func zeroHash() string {
	return strings.Repeat("0", 64)
}

// calculateHash вычисляет хеш записи.
func calculateHash(data EntryData) (string, error) {

	encoded, err := json.Marshal(data)
	if err != nil {
		return "", err
	}

	h := gost34112012256.New()

	h.Write([]byte(hashDomain))
	h.Write(encoded)

	return hex.EncodeToString(h.Sum(nil)), nil
}

// validateEvent допускает только заранее
// определённые категории событий.
func validateEvent(data EntryData) error {

	switch data.Operation {
	case OpKeygen, OpSign, OpVerify,
		OpVerifyTrusted, OpTrustImport, OpTrustRemove:
	default:
		return errors.New("invalid operation")
	}

	switch data.Result {
	case ResultSuccess, ResultInvalid,
		ResultDenied, ResultError:
	default:
		return errors.New("invalid result")
	}

	switch data.Reason {
	case ReasonNone, ReasonAuthentication,
		ReasonUntrustedKey, ReasonInvalidSig,
		ReasonKeyIDMismatch, ReasonIO,
		ReasonInvalidInput, ReasonOther:
	default:
		return errors.New("invalid reason")
	}

	if data.DurationMS < 0 {
		return errors.New("invalid duration")
	}

	if data.KeyID != "" {
		decoded, err := hex.DecodeString(data.KeyID)

		if err != nil || len(decoded) != container.KeyIDSize {
			return errors.New("invalid key ID")
		}
	}

	if _, err := time.Parse(
		time.RFC3339Nano, data.Timestamp,
	); err != nil {
		return errors.New("invalid timestamp")
	}

	return nil
}

// parseEntries проверяет целостность журнала.
func parseEntries(data []byte) ([]Entry, error) {

	if len(data) == 0 {
		return nil, nil
	}

	if data[len(data)-1] != '\n' {
		return nil, fmt.Errorf(
			"%w: incomplete last record",
			ErrIntegrity,
		)
	}

	lines := bytes.Split(data[:len(data)-1], []byte{'\n'})

	entries := make([]Entry, 0, len(lines))

	previous := zeroHash()

	for i, line := range lines {

		var entry Entry

		if err := json.Unmarshal(line, &entry); err != nil {
			return nil, fmt.Errorf(
				"%w: invalid JSON at line %d",
				ErrIntegrity, i+1,
			)
		}

		// Проверяем каноническое представление.
		canonical, err := json.Marshal(entry)

		if err != nil || !bytes.Equal(canonical, line) {
			return nil, fmt.Errorf(
				"%w: invalid encoding at line %d",
				ErrIntegrity, i+1,
			)
		}

		if err := validateEvent(entry.EntryData); err != nil {
			return nil, fmt.Errorf(
				"%w: invalid event at line %d",
				ErrIntegrity, i+1,
			)
		}

		if entry.Sequence != uint64(i+1) ||
			entry.PrevHash != previous {

			return nil, fmt.Errorf(
				"%w: broken chain at line %d",
				ErrIntegrity, i+1,
			)
		}

		expected, err := calculateHash(entry.EntryData)
		if err != nil {
			return nil, err
		}

		if entry.Hash != expected {
			return nil, fmt.Errorf(
				"%w: hash mismatch at line %d",
				ErrIntegrity, i+1,
			)
		}

		entries = append(entries, entry)
		previous = entry.Hash
	}

	return entries, nil
}

func readLimited(file *os.File) ([]byte, error) {

	info, err := file.Stat()
	if err != nil {
		return nil, err
	}

	if !info.Mode().IsRegular() {
		return nil, errors.New("not a regular file")
	}

	if info.Size() > MaxJournalSize {
		return nil, errors.New("journal is too large")
	}

	data, err := io.ReadAll(
		io.LimitReader(file, MaxJournalSize+1),
	)
	if err != nil {
		return nil, err
	}

	if len(data) > MaxJournalSize {
		return nil, errors.New("journal is too large")
	}

	return data, nil
}

// Open открывает существующий или создаёт новый журнал.
// Перед добавлением записей проверяется вся цепочка.

func Open(path string) (*Journal, error) {

	if path == "" {
		return nil, errors.New("empty journal path")
	}

	absolutePath, err := filepath.Abs(path)
	if err != nil {
		return nil, err
	}

	path = absolutePath

	if err := os.MkdirAll(
		filepath.Dir(path), 0700,
	); err != nil {
		return nil, err
	}

	lockPath := path + ".lock"

	lockFile, err := os.OpenFile(
		lockPath,
		os.O_WRONLY|os.O_CREATE|os.O_EXCL,
		0600,
	)

	if errors.Is(err, os.ErrExist) {
		return nil, ErrJournalBusy
	}

	if err != nil {
		return nil, err
	}

	opened := false

	defer func() {
		if !opened {
			lockFile.Close()
			os.Remove(lockPath)
		}
	}()

	file, err := os.OpenFile(
		path,
		os.O_RDWR|os.O_CREATE|os.O_APPEND,
		0600,
	)

	if err != nil {
		return nil, err
	}

	data, err := readLimited(file)
	if err != nil {
		file.Close()
		return nil, err
	}

	entries, err := parseEntries(data)
	if err != nil {
		file.Close()
		return nil, err
	}

	journal := &Journal{
		file:     file,
		lockFile: lockFile,
		sequence: uint64(len(entries)),
		lastHash: zeroHash(),
		size:     len(data),
	}

	if len(entries) > 0 {
		journal.lastHash = entries[len(entries)-1].Hash
	}

	opened = true

	return journal, nil
}

// CheckReady checks known failure conditions before performing an operation.
// This is not a disk-space reservation and cannot prevent a later I/O failure.
// The audited service serializes operations and owns this journal exclusively.
func (j *Journal) CheckReady() error {
	j.mu.Lock()
	defer j.mu.Unlock()
	if j.file == nil || j.broken {
		return errors.New("journal is unavailable")
	}
	if j.size > MaxJournalSize-maxEntrySize {
		return ErrJournalFull
	}
	info, err := j.file.Stat()
	if err != nil {
		return err
	}
	if info.Size() != int64(j.size) {
		j.broken = true
		return fmt.Errorf("%w: journal size changed", ErrIntegrity)
	}
	return nil
}

// Append добавляет событие в журнал.
func (j *Journal) Append(
	operation string,
	result string,
	reason string,
	id *container.KeyID,
	duration time.Duration,
) error {

	j.mu.Lock()
	defer j.mu.Unlock()

	if j.file == nil || j.broken {
		return errors.New("journal is unavailable")
	}

	if duration < 0 {
		return errors.New("invalid duration")
	}

	data := EntryData{
		Sequence:   j.sequence + 1,
		Timestamp:  time.Now().UTC().Format(time.RFC3339Nano),
		Operation:  operation,
		Result:     result,
		Reason:     reason,
		DurationMS: duration.Milliseconds(),
		PrevHash:   j.lastHash,
	}

	if id != nil {
		data.KeyID = hex.EncodeToString(id[:])
	}

	if err := validateEvent(data); err != nil {
		return err
	}

	hash, err := calculateHash(data)
	if err != nil {
		return err
	}

	entry := Entry{
		EntryData: data,
		Hash:      hash,
	}

	line, err := json.Marshal(entry)
	if err != nil {
		return err
	}

	line = append(line, '\n')

	if len(line) > maxEntrySize {
		return errors.New("journal record exceeds V1 bound")
	}
	if j.size+len(line) > MaxJournalSize {
		return ErrJournalFull
	}

	n, err := j.file.Write(line)

	if err == nil && n != len(line) {
		err = io.ErrShortWrite
	}

	if err != nil {
		j.broken = true
		return err
	}

	if err := j.file.Sync(); err != nil {
		j.broken = true
		return err
	}

	j.sequence = data.Sequence
	j.lastHash = hash
	j.size += len(line)

	return nil
}

// ReadAll читает журнал и проверяет его целостность.
// Не изменяет содержимое файла.
func ReadAll(path string) ([]Entry, error) {

	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}

	defer file.Close()

	data, err := readLimited(file)
	if err != nil {
		return nil, err
	}

	return parseEntries(data)
}

// Close закрывает журнал.

func (j *Journal) Close() error {

	j.mu.Lock()
	defer j.mu.Unlock()

	if j.file == nil {
		return nil
	}

	fileErr := j.file.Close()

	j.file = nil

	if j.lockFile == nil {
		return fileErr
	}

	lockPath := j.lockFile.Name()

	lockErr := j.lockFile.Close()

	j.lockFile = nil

	removeErr := os.Remove(lockPath)

	return errors.Join(
		fileErr,
		lockErr,
		removeErr,
	)
}
