package identity

import "os"

// ReadFile reads a profile entry without blocking replacement of the file.
func ReadFile(path string) ([]byte, error) { return os.ReadFile(path) }
