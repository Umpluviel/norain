package upgrade

import (
	"testing"

	"golang.org/x/sys/unix"
)

func TestPowerLossExtDriverIdentification(t *testing.T) {
	mounts := []byte("10 1 8:1 / / rw shared:1 - ext4 /dev/sda1 rw\n" +
		"11 10 8:10 / /data rw - ext2 /dev/sda10 rw\n" +
		"12 10 7:0 /some\\040dir /tmp/work rw - ext3 /dev/loop0 rw\n" +
		"13 10 8:2 / /tmp rw - ext4extra /dev/sda2 rw\n")
	for _, test := range []struct {
		major, minor uint32
		skip         bool
	}{
		{8, 1, true}, {8, 10, false}, {7, 0, true}, {8, 2, false}, {8, 11, false},
	} {
		got := usesExtJournalDriver(mounts, unix.Mkdev(test.major, test.minor))
		if got != test.skip {
			t.Errorf("device %d:%d: skip=%t want %t", test.major, test.minor, got, test.skip)
		}
	}
	for _, missing := range []string{"", "incomplete - ext4 device rw", "1 0 8:1 / / rw - "} {
		if usesExtJournalDriver([]byte(missing), unix.Mkdev(8, 1)) {
			t.Fatalf("incomplete mount metadata must not skip persistence: %q", missing)
		}
	}
}
