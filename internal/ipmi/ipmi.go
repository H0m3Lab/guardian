// Package ipmi reads hardware status over IPMI, in-band (/dev/ipmi0) or over the LAN (lanplus).
// Read-only by construction: the underlying client is never exposed; this file is the only place
// that calls it, and allowlist_test.go fails the build if any other client method is used here.
//
// Called by internal/poller only. Everything a BMC sends (sensor names, event texts, numbers) is untrusted: it is
// passed on as plain data and escaped by the pages.
package ipmi

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"sort"
	"strings"
	"time"

	ipmiclient "github.com/bougou/go-ipmi/pkg/client"
	"github.com/bougou/go-ipmi/pkg/command/chassis"
	"github.com/bougou/go-ipmi/pkg/command/dcmi"
	"github.com/bougou/go-ipmi/pkg/command/storage"
	"github.com/bougou/go-ipmi/pkg/types"

	"github.com/H0m3Lab/guardian/internal/model"
	"github.com/H0m3Lab/guardian/internal/redact"
)

// reader is the ONLY surface of the IPMI client this package may use. The compiler enforces the
// read-only allowlist: power control, user/LAN changes, raw commands and SEL clear are not reachable.
type reader interface {
	GetSensors(ctx context.Context, filterOptions ...ipmiclient.SensorFilterOption) ([]*types.Sensor, error)
	GetDCMIPowerReading(ctx context.Context) (*dcmi.GetDCMIPowerReadingResponse, error)
	GetChassisStatus(ctx context.Context) (*chassis.GetChassisStatusResponse, error)
	GetSELInfo(ctx context.Context) (*storage.GetSELInfoResponse, error)
	GetSELEntries(ctx context.Context, startRecordID uint16) ([]*types.SEL, error)
	Close(ctx context.Context) error
}

// Conn is one open IPMI session. src is the target id, written on every item it produces.
type Conn struct {
	c   reader
	src string
}

// --- Connect --------------------------------------------------------------------------------------------------

// ensureDevice loads ipmi_devintf once, only when /dev/ipmi0 is missing.
// A failure is ignored here: the connect that follows reports the real problem.
func ensureDevice(ctx context.Context) {
	if _, err := os.Stat("/dev/ipmi0"); err == nil {
		return
	}
	_ = exec.CommandContext(ctx, "/sbin/modprobe", "ipmi_devintf").Run()
}

// OpenLocal connects in-band (/dev/ipmi0).
func OpenLocal(ctx context.Context, src string) (*Conn, error) {
	ensureDevice(ctx)
	c, err := ipmiclient.NewOpenClient()
	if err != nil {
		return nil, err
	}
	c.WithTimeout(20 * time.Second)
	if err := c.Connect(ctx); err != nil {
		return nil, fmt.Errorf("ipmi in-band: %w", err)
	}
	return &Conn{c: c, src: src}, nil
}

// OpenLAN connects with lanplus at USER privilege (enough to read; never asks for more).
// So even an admin account entered by mistake is used with read rights only (untested).
func OpenLAN(ctx context.Context, host string, port, cipher int, user, pass, src string) (*Conn, error) {
	c, err := ipmiclient.NewClient(host, port, user, pass)
	if err != nil {
		return nil, err
	}
	c.WithInterface(ipmiclient.InterfaceLanplus).
		WithCipherSuiteID(types.CipherSuiteID(cipher)).
		WithMaxPrivilegeLevel(types.PrivilegeLevelUser).
		WithTimeout(15 * time.Second).
		WithRetry(1)
	if err := c.Connect(ctx); err != nil {
		// this text reaches the log and the pages: the password must not be in it.
		// Proven for the helper: internal/redact/redact_test.go TestErrHidesSecretKeepsChain
		return nil, scrub(fmt.Errorf("ipmi lan %s: %w", host, err), pass)
	}
	return &Conn{c: c, src: src}, nil
}

// scrub removes the password from an error text.
func scrub(err error, secret string) error { return redact.Err(err, secret) }

// Close ends the session. A failed close is ignored: the readings are already in.
func (k *Conn) Close(ctx context.Context) { _ = k.c.Close(ctx) }

func f64(v float64) *float64 { return &v }

// --- Sensors --------------------------------------------------------------------------------------------------

// badWords mark an active event of a discrete (on/off) sensor as a problem. Compared in lower case.
var badWords = []string{"fail", "fault", "error", "critical", "lost", "uncorrectable", "predictive", "degraded", "removed", "absent", "non-recoverable", "asserted: low"}

// Sensors reads all SDR sensors and normalises them.
// Also returns the sensor names by number, which Events needs for readable messages. Sensors that are not present,
// switched off or without a valid reading are left out.
func (k *Conn) Sensors(ctx context.Context, now time.Time) ([]model.Item, map[uint8]string, error) {
	ss, err := k.c.GetSensors(ctx)
	if err != nil {
		return nil, nil, err
	}
	names := map[uint8]string{}
	var items []model.Item
	for _, s := range ss {
		names[s.Number] = s.Name
		if s.NotPresent || s.ScanningDisabled || !s.IsReadingValid() {
			continue
		}
		if s.IsThreshold() {
			unit := s.SensorUnit.String()
			it := model.Item{Kind: kindOf(unit, s.Name), Name: s.Name, Value: f64(s.Value), Unit: shortUnit(unit), Observed: now, Source: k.src}
			// the BMC compares the reading with its own limits; its verdict is used as is
			switch types.SensorThresholdStatus(s.Threshold.ThresholdStatus) {
			case types.SensorThresholdStatus_OK:
				it.State = model.OK
			case types.SensorThresholdStatus_LNC, types.SensorThresholdStatus_UNC:
				it.State = model.Warning
			case types.SensorThresholdStatus_LCR, types.SensorThresholdStatus_UCR, types.SensorThresholdStatus_LNR, types.SensorThresholdStatus_UNR:
				it.State = model.Critical
			default:
				it.State = model.OK
			}
			// the limits are only shown next to the reading; 0 is treated as "not set"
			if v := s.Threshold.UCR; v != 0 && s.IsThresholdReadable(types.SensorThresholdType_UCR) {
				it.CritHigh = f64(v)
			}
			if v := s.Threshold.UNC; v != 0 && s.IsThresholdReadable(types.SensorThresholdType_UNC) {
				it.WarnHigh = f64(v)
			}
			if v := s.Threshold.LCR; v != 0 && s.IsThresholdReadable(types.SensorThresholdType_LCR) {
				it.CritLow = f64(v)
			}
			if v := s.Threshold.LNC; v != 0 && s.IsThresholdReadable(types.SensorThresholdType_LNC) {
				it.WarnLow = f64(v)
			}
			items = append(items, it)
			continue
		}
		// discrete sensor: keep it only if it reports active events; flag known failure words.
		ev := s.DiscreteActiveEventsString()
		if len(ev) == 0 {
			continue
		}
		txt := strings.Join(ev, ", ")
		st := model.OK
		low := strings.ToLower(txt)
		for _, w := range badWords {
			if strings.Contains(low, w) {
				st = model.Warning
				break
			}
		}
		items = append(items, model.Item{Kind: discreteKind(s.Name, s.SensorType.String()), Name: s.Name, State: st, Text: txt, Observed: now, Source: k.src})
	}
	return items, names, nil
}

// kindOf maps the unit of a threshold sensor to the item kind the pages group by.
func kindOf(unit, name string) string {
	u := strings.ToLower(unit)
	switch {
	case strings.Contains(u, "degrees"):
		return "temp"
	case strings.Contains(u, "rpm"):
		return "fan"
	case strings.Contains(u, "volt"):
		return "voltage"
	case strings.Contains(u, "watt"):
		return "power"
	case strings.Contains(u, "amp"):
		return "current"
	}
	return "sensor"
}

// shortUnit turns the long IPMI unit name into the short one shown on the pages; unknown units stay as they are.
func shortUnit(u string) string {
	l := strings.ToLower(u)
	switch {
	case strings.Contains(l, "degrees c"):
		return "°C"
	case strings.Contains(l, "rpm"):
		return "RPM"
	case strings.Contains(l, "volt"):
		return "V"
	case strings.Contains(l, "watt"):
		return "W"
	case strings.Contains(l, "amp"):
		return "A"
	}
	return u
}

// discreteKind guesses the item kind of a discrete sensor from its name and type.
func discreteKind(name, typ string) string {
	l := strings.ToLower(name + " " + typ)
	switch {
	case strings.Contains(l, "drive") || strings.Contains(l, "hdd") || strings.Contains(l, "ssd"):
		return "disk"
	case strings.Contains(l, "power supply") || strings.Contains(l, "psu") || strings.Contains(l, "power unit"):
		return "psu"
	case strings.Contains(l, "memory") || strings.Contains(l, "dimm"):
		return "memory"
	case strings.Contains(l, "processor") || strings.Contains(l, "cpu"):
		return "cpu"
	}
	return "sensor"
}

// --- Power ----------------------------------------------------------------------------------------------------

// Power reads DCMI power (watts). ok=false when the BMC does not support DCMI.
func (k *Conn) Power(ctx context.Context) (float64, bool) {
	r, err := k.c.GetDCMIPowerReading(ctx)
	if err != nil || r == nil {
		return 0, false
	}
	return float64(r.CurrentPower), true
}

// PowerOn reads chassis power state.
// It adds one critical item when the chassis reports a power fault. The poller fills in that item's time.
func (k *Conn) PowerOn(ctx context.Context) (*bool, []model.Item, error) {
	r, err := k.c.GetChassisStatus(ctx)
	if err != nil {
		return nil, nil, err
	}
	on := r.PowerIsOn
	var items []model.Item
	if r.PowerFault || r.PowerControlFault || r.PowerOverload {
		items = append(items, model.Item{Kind: "psu", Name: "Chassis power", State: model.Critical, Text: fmt.Sprintf("fault=%v control_fault=%v overload=%v", r.PowerFault, r.PowerControlFault, r.PowerOverload), Source: k.src})
	}
	return &on, items, nil
}

// --- Event log ------------------------------------------------------------------------------------------------

// Events reads SEL entries starting at fromID (0 = all), returns them newest first plus the last record id.
// The int is the number of entries in the whole log. An empty log gives last id 0, so the next read starts at the
// beginning. On an error the given fromID comes back unchanged.
func (k *Conn) Events(ctx context.Context, fromID uint16, names map[uint8]string) ([]model.Event, uint16, int, error) {
	info, err := k.c.GetSELInfo(ctx)
	if err != nil {
		return nil, fromID, 0, err
	}
	total := int(info.Entries)
	if total == 0 {
		return nil, 0, 0, nil
	}
	recs, err := k.c.GetSELEntries(ctx, fromID)
	if err != nil {
		return nil, fromID, total, err
	}
	var out []model.Event
	last := fromID
	for _, r := range recs {
		if r == nil {
			continue
		}
		last = r.RecordID
		ev := model.Event{ID: fmt.Sprintf("%04x", r.RecordID), Severity: "info", Source: k.src}
		if r.Standard != nil {
			ev.Time = r.Standard.Timestamp
			// sensor number not in the list just read: fall back to the sensor type
			n := names[uint8(r.Standard.SensorNumber)]
			if n == "" {
				n = r.Standard.SensorType.String()
			}
			dir := "Asserted"
			if r.Standard.EventDir {
				dir = "Deasserted"
			}
			ev.Message = fmt.Sprintf("%s: %s (%s)", n, r.Standard.EventString(), dir)
			ev.Severity = severity(fmt.Sprint(r.Standard.EventSeverity()))
		} else {
			ev.Message = "OEM record"
		}
		out = append(out, ev)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Time.After(out[j].Time) })
	return out, last, total, nil
}

// severity maps the BMC's words to critical, warning, ok or info. Unknown words become info.
func severity(s string) string {
	l := strings.ToLower(s)
	switch {
	case strings.Contains(l, "warn") || strings.Contains(l, "non-critical"): // before "critical", which it contains
		return "warning"
	case strings.Contains(l, "critical") || strings.Contains(l, "non-recoverable"):
		return "critical"
	case strings.Contains(l, "ok") || strings.Contains(l, "normal"):
		return "ok"
	}
	return "info"
}
