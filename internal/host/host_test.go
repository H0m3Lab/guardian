package host

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/H0m3Lab/guardian/internal/model"
)

// A failed disk that was pulled out must show; empty slots and an array without parity must not.
func TestRemovedDisabledDiskIsShown(t *testing.T) {
	old := DisksINI
	defer func() { DisksINI = old }()
	DisksINI = filepath.Join(t.TempDir(), "disks.ini")
	ini := `["parity"]
name="parity"
device=""
idSb=""
status="DISK_NP_DSBL"
color="grey-off"
["parity2"]
name="parity2"
device=""
idSb="WDC_1"
status="DISK_NP_DSBL"
color="red-off"
["disk1"]
name="disk1"
device="sdb"
status="DISK_OK"
color="green-on"
numErrors="0"
["disk2"]
name="disk2"
device=""
idSb="WDC_2"
status="DISK_NP_DSBL"
color="red-off"
["disk3"]
name="disk3"
device=""
status="DISK_NP"
color="grey-off"
`
	if err := os.WriteFile(DisksINI, []byte(ini), 0o600); err != nil {
		t.Fatal(err)
	}
	items, err := Collect(context.Background(), "t", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]model.State{}
	for _, it := range items {
		if it.Kind == "disk" {
			got[it.Name] = it.State
		}
	}
	if len(got) != 3 || got["disk1 (sdb)"] != model.OK || got["disk2 (no disk)"] != model.Critical || got["parity2 (no disk)"] != model.Critical {
		t.Fatalf("got %v", got)
	}
}

// One of the two sources fails: its part must be named, not just be gone. No zpool command, or no ZFS module, is normal.
func TestOneFailedSourceIsShown(t *testing.T) {
	oldIni, oldZFS := DisksINI, ZFSLoaded
	defer func() { DisksINI, ZFSLoaded = oldIni, oldZFS }()
	dir := t.TempDir()
	good := filepath.Join(dir, "disks.ini")
	os.WriteFile(good, []byte("[\"disk1\"]\nname=\"disk1\"\ndevice=\"sdb\"\nstatus=\"DISK_OK\"\ncolor=\"green-on\"\n"), 0o600)
	bin := filepath.Join(dir, "bin")
	os.MkdirAll(bin, 0o755)
	t.Setenv("PATH", bin)
	zpool := func(body string) { os.WriteFile(filepath.Join(bin, "zpool"), []byte("#!/bin/sh\n"+body+"\n"), 0o755) }
	for _, c := range []struct {
		name, ini, zpool, zfs string
		warn                  string
	}{
		{"both fine", good, "echo 'tank ONLINE 5%'", dir, ""},
		{"no disk list", filepath.Join(dir, "none"), "echo 'tank ONLINE 5%'", dir, "Disk list"},
		{"zpool fails", good, "exit 1", dir, "ZFS pools"},
		{"ZFS not loaded", good, "exit 1", filepath.Join(dir, "none"), ""},
		{"no zpool command", good, "", dir, ""},
	} {
		if c.zpool == "" {
			os.Remove(filepath.Join(bin, "zpool"))
		} else {
			zpool(c.zpool)
		}
		DisksINI, ZFSLoaded = c.ini, c.zfs
		items, err := Collect(context.Background(), "t", time.Now())
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		warn := ""
		for _, it := range items {
			if it.State == model.Warning {
				warn += it.Name
			}
		}
		if warn != c.warn {
			t.Errorf("%s: warning %q, want %q", c.name, warn, c.warn)
		}
	}
}
