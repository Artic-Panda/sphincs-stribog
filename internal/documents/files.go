package documents

import (
	"errors"
	"io"
	"os"
)

var ErrFileTooLarge = errors.New("file is too large")

// ReadLimited читает файл с ограничением размера.
func ReadLimited(path string, maxSize int) ([]byte, error) {

	if maxSize < 0 {
		return nil, errors.New("invalid size limit")
	}

	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}

	defer file.Close()

	info, err := file.Stat()
	if err != nil {
		return nil, err
	}

	if !info.Mode().IsRegular() {
		return nil, errors.New("not a regular file")
	}

	if info.Size() > int64(maxSize) {
		return nil, ErrFileTooLarge
	}

	// Дополнительное ограничение на случай,
	// если размер файла изменился после проверки.
	reader := io.LimitReader(
		file,
		int64(maxSize)+1,
	)

	data, err := io.ReadAll(reader)
	if err != nil {
		return nil, err
	}

	if len(data) > maxSize {
		return nil, ErrFileTooLarge
	}

	return data, nil
}

// WriteNew создаёт новый файл.
// Перезапись существующих файлов запрещена.
func WriteNew(path string, data []byte) error {

	file, err := os.OpenFile(
		path,
		os.O_WRONLY|os.O_CREATE|os.O_EXCL,
		0600,
	)

	if err != nil {
		return err
	}

	_, writeErr := file.Write(data)

	if writeErr == nil {
		writeErr = file.Sync()
	}

	closeErr := file.Close()

	if err := errors.Join(writeErr, closeErr); err != nil {

		// Попытка удаления неполностью записанного файла.
		return errors.Join(err, os.Remove(path))
	}

	return nil
}
