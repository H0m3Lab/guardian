// Package host reads this Unraid server's own disk and ZFS pool health (read-only: state files + zpool list).
//
// Called by internal/poller for targets of type "host". Reads Unraid's own state file and runs `zpool list`, so no disk
// is asked anything directly. It changes nothing on the server.
package host

import (
	"bufio"
	"context"
	"errors"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"time"

	"github.com/H0m3Lab/guardian/internal/model"
)

// DisksINI is Unraid's runtime disk state file. ZFSLoaded exists while the kernel's ZFS module is loaded.
var (
	DisksINI  = "/var/local/emhttp/disks.ini"
	ZFSLoaded = "/sys/module/zfs"
)

// Collect returns one item per array/pool disk plus one per ZFS pool.
// Returns an error only when both sources fail. When one fails, a warning takes the place of its items, so disks or pools
// never just disappear. A server that does not use ZFS (no zpool command, or the module not loaded) is normal, not a
// failure. Proven: host_test.go TestOneFailedSourceIsShown.
func Collect(ctx context.Context, src string, now time.Time) ([]model.Item, error) {
	var items []model.Item
	// --- Array and pool disks, from Unraid's state file ---
	disks, err := parseDisksINI(DisksINI)
	if err == nil {
		for _, d := range disks {
			// DISK_NP_DSBL: the slot is disabled and its disk is gone. For parity it is also what an array without parity shows,
			// so there it only counts when Unraid still knows which disk belongs in it (idSb).
			// Proven: host_test.go TestRemovedDisabledDiskIsShown (with made-up files; not seen on a real server).
			if d["status"] == "DISK_NP_DSBL" && (d["idSb"] != "" || !strings.HasPrefix(d["name"], "parity")) {
				items = append(items, model.Item{Kind: "disk", Name: d["name"] + " (no disk)", State: model.Critical,
					Text: strings.TrimSpace(d["idSb"] + " disabled and missing"), Observed: now, Source: src})
				continue
			}
			// empty slots are listed too
			if d["device"] == "" || d["status"] == "DISK_NP" || d["status"] == "DISK_NP_DSBL" {
				continue
			}
			name := d["name"]
			st := model.OK
			txt := d["status"]
			color := d["color"]
			// Unraid's own status colour: red = disabled or failed, yellow = its contents are not trusted yet (e.g. a rebuild)
			switch {
			case strings.HasPrefix(color, "red"):
				st = model.Critical
			case strings.HasPrefix(color, "yellow"):
				st = model.Warning
			}
			// read or write errors are a warning even when Unraid still shows the disk as good
			if n, _ := strconv.Atoi(d["numErrors"]); n > 0 {
				st = model.Worst(st, model.Warning)
				txt += ", " + d["numErrors"] + " errors"
			}
			it := model.Item{Kind: "disk", Name: name + " (" + d["device"] + ")", State: st, Text: strings.TrimSpace(d["id"] + " " + txt), Observed: now, Source: src}
			// a disk that is spun down has "*" here: no temperature then, and we never wake it to get one
			if t, err := strconv.ParseFloat(d["temp"], 64); err == nil {
				it.Value, it.Unit = &t, "°C"
			}
			items = append(items, it)
		}
	}
	// --- ZFS pools ---
	out, zerr := exec.CommandContext(ctx, "zpool", "list", "-H", "-o", "name,health,capacity").Output()
	if zerr == nil {
		sc := bufio.NewScanner(strings.NewReader(string(out)))
		for sc.Scan() {
			f := strings.Fields(sc.Text())
			if len(f) < 3 {
				continue
			}
			st := model.OK
			// DEGRADED still works, with less redundancy; anything else (FAULTED, UNAVAIL, SUSPENDED ...) does not
			switch f[1] {
			case "ONLINE":
			case "DEGRADED":
				st = model.Warning
			default:
				st = model.Critical
			}
			items = append(items, model.Item{Kind: "pool", Name: "ZFS pool " + f[0], State: st, Text: f[1] + ", " + f[2] + " used", Observed: now, Source: src})
		}
	}
	if err != nil && zerr != nil {
		return nil, err
	}
	missing := func(kind, name string, why error) {
		items = append(items, model.Item{Kind: kind, Name: name, State: model.Warning, Text: "could not be read: " + why.Error(), Observed: now, Source: src})
	}
	if err != nil {
		missing("disk", "Disk list", err)
	}
	if _, merr := os.Stat(ZFSLoaded); zerr != nil && merr == nil && !errors.Is(zerr, exec.ErrNotFound) {
		missing("pool", "ZFS pools", zerr)
	}
	return items, nil
}

// parseDisksINI reads the ["name"] sections with key="value" lines into one map per disk, in file order.
func parseDisksINI(path string) ([]map[string]string, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var out []map[string]string
	var cur map[string]string
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		l := strings.TrimSpace(sc.Text())
		if strings.HasPrefix(l, "[") {
			cur = map[string]string{}
			out = append(out, cur)
			continue
		}
		if cur == nil {
			continue
		}
		k, v, ok := strings.Cut(l, "=")
		if ok {
			cur[k] = strings.Trim(v, `"`)
		}
	}
	return out, sc.Err()
}
