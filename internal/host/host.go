// Package host reads this Unraid server's own disk and ZFS pool health (read-only: state files + zpool list).
package host

import (
	"bufio"
	"context"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"time"

	"github.com/H0m3Lab/guardian/internal/model"
)

// DisksINI is Unraid's runtime disk state file.
var DisksINI = "/var/local/emhttp/disks.ini"

// Collect returns one item per array/pool disk plus one per ZFS pool.
func Collect(ctx context.Context, src string, now time.Time) ([]model.Item, error) {
	var items []model.Item
	disks, err := parseDisksINI(DisksINI)
	if err == nil {
		for _, d := range disks {
			if d["device"] == "" || d["status"] == "DISK_NP" || d["status"] == "DISK_NP_DSBL" {
				continue
			}
			name := d["name"]
			st := model.OK
			txt := d["status"]
			color := d["color"]
			switch {
			case strings.HasPrefix(color, "red"):
				st = model.Critical
			case strings.HasPrefix(color, "yellow"):
				st = model.Warning
			}
			if n, _ := strconv.Atoi(d["numErrors"]); n > 0 {
				st = model.Worst(st, model.Warning)
				txt += ", " + d["numErrors"] + " errors"
			}
			it := model.Item{Kind: "disk", Name: name + " (" + d["device"] + ")", State: st, Text: strings.TrimSpace(d["id"] + " " + txt), Observed: now, Source: src}
			if t, err := strconv.ParseFloat(d["temp"], 64); err == nil {
				it.Value, it.Unit = &t, "°C"
			}
			items = append(items, it)
		}
	}
	out, zerr := exec.CommandContext(ctx, "zpool", "list", "-H", "-o", "name,health,capacity").Output()
	if zerr == nil {
		sc := bufio.NewScanner(strings.NewReader(string(out)))
		for sc.Scan() {
			f := strings.Fields(sc.Text())
			if len(f) < 3 {
				continue
			}
			st := model.OK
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
	return items, nil
}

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
