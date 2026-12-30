package main

import (
	"golang.org/x/sys/windows"
	"testing"
)

func TestRegistrationBusyCheckpointKeepsNetworkUsable(t *testing.T) {
	root := profile(t.TempDir())
	catalogCall(t, root, true, "add", "Team")
	d := profile(root.path("networks/Team"))
	cli := func(args ...string) error {
		return run(t.Context(), append([]string{"-dir", string(d), "network"}, args...))
	}
	if err := cli("create", "-name", "Creator", "-shared"); err != nil {
		t.Fatal(err)
	}
	k, err := d.keys()
	if err != nil {
		t.Fatal(err)
	}
	dissolve := func() error { return cli("authority", "dissolve", "-id", k.Device.ID(), "-version", "1", "-apply") }
	for _, file := range []string{membershipFile, "network.nri"} {
		name, err := windows.UTF16PtrFromString(d.path(file))
		if err != nil {
			t.Fatal(err)
		}
		h, err := windows.CreateFile(name, windows.GENERIC_READ, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE, nil, windows.OPEN_EXISTING, windows.FILE_ATTRIBUTE_NORMAL, 0)
		if err != nil {
			t.Fatal(err)
		}
		err = dissolve()
		windows.CloseHandle(h)
		if err == nil {
			t.Fatal("unexpected commit with busy file", file)
		}
		if row := d.describeNetwork("Team"); row.State != "member" || row.RosterVersion != 1 || row.Error != "" {
			t.Fatalf("%s left a partial dissolution: state=%s v%d %s", file, row.State, row.RosterVersion, row.Error)
		}
		checkReport(t, d, true, "-offline")
	}
	if err := dissolve(); err != nil {
		t.Fatal("retry", err)
	}
	if row := d.describeNetwork("Team"); row.State != "dissolved" {
		t.Fatal(row.State, row.Error)
	}
	checkReport(t, d, true, "-offline")
	catalogCall(t, root, true, "archive", "Team", "-apply")
}
