package durable

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
)

// ErrUnknownCommit means the rename succeeded but durability after a crash
// could not be established. Re-read the state before performing another write.
var ErrUnknownCommit = errors.New("replacement durability is unknown")

func AtomicWrite(path string, data []byte, permissions os.FileMode) error {
	dir := filepath.Dir(path)
	parent, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer parent.Close()
	file, err := os.CreateTemp(dir, ".neo-")
	if err != nil {
		return err
	}
	defer os.Remove(file.Name())
	if err = file.Chmod(permissions); err == nil {
		_, err = file.Write(data)
	}
	if err == nil {
		err = file.Sync()
	}
	if closeErr := file.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return err
	}
	if err := os.Rename(file.Name(), path); err != nil {
		return err
	}
	return syncReplacement(parent)
}

// ConfirmReplacement retries the directory sync before a caller relies on
// a receipt read after an ambiguous replacement.
func ConfirmReplacement(dir string) error {
	parent, err := os.Open(dir)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrUnknownCommit, err)
	}
	defer parent.Close()
	return syncReplacement(parent)
}

func syncReplacement(parent *os.File) error {
	if err := parent.Sync(); err != nil {
		return fmt.Errorf("%w: %w", ErrUnknownCommit, err)
	}
	return nil
}
