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
