package upgrade

import (
	"encoding/json"
	"errors"
	"os"
	"time"
)

// Keep operator reports separate from the private, short-lived journal.
// No profile paths, addresses, credentials, exception text or arguments.
type resultRecord struct {
	At           time.Time `json:"started_utc"`
	Duration     int64     `json:"duration_ms"`
	From         string    `json:"from"`
	Target       string    `json:"target"`
	Verification string    `json:"verification"`
	Rollback     string    `json:"rollback"`
	Stage        int       `json:"stage"`
}

// Identify old releases without executing an arbitrary installed binary.
func knownCore(digest string) string {
	switch digest {
	case "5ec072d871df284aa1af331f29375e4ff48e2821fca8674b827c1507a04d27a8":
		return "3.0.0"
	case "80d51415d85f4f62e392f47da67b43f9c4e30552c2ff74a65719648660ed61f9":
		return "3.0.1"
	case "e27313e48b213c76f334adc600f18830fc9d0bebc11fd7ef0adf5468e02a8114":
		return "3.0.2-dev"
	}
	return "unknown"
}

func (r resultRecord) write(dir string) error {
	f, err := os.CreateTemp(dir, "norain-upgrade-*.json")
	if err != nil {
		return err
	}
	err = errors.Join(json.NewEncoder(f).Encode(r), f.Sync(), f.Close())
	if err != nil {
		_ = os.Remove(f.Name())
		return err
	}
	return syncDirectory(dir)
}
