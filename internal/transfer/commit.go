package transfer

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"syscall"
)

// ErrTargetExists is returned when CommitNoReplace refuses to overwrite an existing target.
var ErrTargetExists = errors.New("TARGET_EXISTS")

// CommitNoReplace atomically commits tempPath to finalPath without overwriting
// an existing target file. Both paths must reside on the same filesystem/volume.
// If finalPath already exists, tempPath is left untouched and ErrTargetExists is returned.
func CommitNoReplace(tempPath, finalPath string) error {
	return commitNoReplace(tempPath, finalPath)
}

// IsCrossDeviceErr reports whether err indicates a cross-volume/cross-device rename or link failure.
func IsCrossDeviceErr(err error) bool {
	if err == nil {
		return false
	}
	var errno syscall.Errno
	if errors.As(err, &errno) {
		if runtime.GOOS == "windows" {
			return errno == 17 // ERROR_NOT_SAME_DEVICE
		}
		return errno == 18 // EXDEV
	}
	return false
}

// CommitNoReplaceCrossDevice attempts CommitNoReplace(tempPath, finalPath) directly,
// and only if that fails with a cross-device error, stages a copy into
// <filepath.Dir(finalPath)>/.norain-staging/ using O_CREATE|O_EXCL before committing
// atomically with CommitNoReplace (never touching <finalPath>.norain.part).
func CommitNoReplaceCrossDevice(tempPath, finalPath string) error {
	return CommitWithFallback(tempPath, finalPath, CommitNoReplace)
}

// CommitWithFallback calls commit only for the final atomic operation. A
// cross-volume copy runs outside the caller's authorization lock. The caller
// must recheck authorization on every commit attempt.
func CommitWithFallback(tempPath, finalPath string, commit func(string, string) error) error {
	err := commit(tempPath, finalPath)
	if err == nil || !IsCrossDeviceErr(err) {
		return err
	}
	if _, statErr := os.Lstat(finalPath); statErr == nil {
		return ErrTargetExists
	}
	fallbackStore := NewStagingStore(filepath.Join(filepath.Dir(finalPath), ".norain-staging"))
	fbHandle, fbErr := fallbackStore.Acquire(StagingAcquireOptions{
		Source:           tempPath,
		NormalizedTarget: finalPath,
		TotalSize:        -1,
		ForceNew:         true,
	})
	if fbErr != nil {
		return fbErr
	}
	defer fbHandle.Release()
	defer fallbackStore.RemoveOwned(fbHandle)
	src, err := os.Open(tempPath)
	if err != nil {
		return err
	}
	dst, err := fbHandle.OpenPartForWrite(0)
	if err != nil {
		_ = src.Close()
		return err
	}
	_, copyErr := io.CopyBuffer(dst, src, make([]byte, MaxChunkSize))
	_ = src.Close()
	syncErr := SyncAndClose(dst)
	if copyErr != nil {
		return copyErr
	}
	if syncErr != nil {
		return syncErr
	}
	return commit(fbHandle.PartPath, finalPath)
}

// SyncAndClose flushes file data to stable storage and closes the file descriptor,
// returning the first error encountered.
func SyncAndClose(f *os.File) error {
	if f == nil {
		return nil
	}
	syncErr := f.Sync()
	closeErr := f.Close()
	if syncErr != nil {
		return syncErr
	}
	return closeErr
}

// VerifyPartDigest verifies partPath's exact byte length and SHA-256 digest on disk
// without committing or modifying the file.
func VerifyPartDigest(partPath string, expectedSize int64, expectedSHA256 string) (string, int64, error) {
	gotHash, gotLen, err := FileDigest(partPath)
	if err != nil {
		return "", 0, err
	}
	if expectedSize >= 0 && gotLen != expectedSize {
		return gotHash, gotLen, errors.New("INVALID_LENGTH")
	}
	if expectedSHA256 != "" && gotHash != expectedSHA256 {
		return gotHash, gotLen, errors.New("INTEGRITY_MISMATCH")
	}
	return gotHash, gotLen, nil
}

// VerifyAndCommitNoReplace verifies partPath's exact byte length and SHA-256 digest
// on disk, then atomically commits it to finalPath without overwriting an existing file.
func VerifyAndCommitNoReplace(partPath, finalPath string, expectedSize int64, expectedSHA256 string) (string, int64, error) {
	gotHash, gotLen, err := VerifyPartDigest(partPath, expectedSize, expectedSHA256)
	if err != nil {
		return gotHash, gotLen, err
	}
	if err := CommitNoReplace(partPath, finalPath); err != nil {
		return gotHash, gotLen, err
	}
	return gotHash, gotLen, nil
}
