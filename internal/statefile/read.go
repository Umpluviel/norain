package statefile

import (
	"errors"
	"io"
	"os"
)

var errSnapshotChanged = errors.New("SNAPSHOT_CHANGED")

// ReadSnapshot returns bytes and metadata from the same regular file.
// If an atomic publish races the initial stat, re-open the replacement once.
// Sharing conflicts use the same bounded platform retries as Replace.
func ReadSnapshot(path string, limit int64) ([]byte, os.FileInfo, error) {
	var data []byte
	var info os.FileInfo
	err := retry(func() error {
		var err error
		data, info, err = readSnapshot(path, limit)
		if errors.Is(err, errSnapshotChanged) {
			data, info, err = readSnapshot(path, limit)
		}
		return err
	})
	if err != nil {
		return nil, nil, err
	}
	return data, info, nil
}

func readSnapshot(path string, limit int64) ([]byte, os.FileInfo, error) {
	before, err := os.Lstat(path)
	if err != nil {
		return nil, nil, err
	}
	if !before.Mode().IsRegular() || before.Size() > limit {
		return nil, nil, errors.New("INVALID_RUNTIME")
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, nil, err
	}
	defer f.Close()
	current, err := f.Stat()
	if err != nil {
		return nil, nil, err
	}
	if !os.SameFile(before, current) {
		return nil, nil, errSnapshotChanged
	}
	b, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, nil, err
	}
	if int64(len(b)) > limit {
		return nil, nil, errors.New("INVALID_RUNTIME")
	}
	return b, current, nil
}
