// Package model holds the normalised hardware/DR status that every collector produces
// and every screen reads. Values always carry when and where they were observed.
package model

import "time"

// --- States ---

// State of one item or one server. Stale and unreachable are never "healthy".
type State string

const (
	OK          State = "ok"
	Warning     State = "warning"
	Critical    State = "critical"
	Stale       State = "stale"       // last good read is older than the stale limit
	Unreachable State = "unreachable" // target did not answer the last poll
	Unknown     State = "unknown"     // never read
)

// rank orders states for roll-ups: the worst wins.
var rank = map[State]int{OK: 0, Unknown: 1, Warning: 2, Stale: 3, Unreachable: 4, Critical: 5}

// Worst returns the more severe of two states.
func Worst(a, b State) State {
	if rank[b] > rank[a] {
		return b
	}
	return a
}

// --- Readings ---

// Item is one reading: a fan, a temperature, a PSU, a DIMM summary, a controller...
// The host collector also uses the kind "pool" for ZFS pools. The limits come from the hardware, when it gives them.
type Item struct {
	Kind     string    `json:"kind"`            // fan|temp|psu|power|memory|cpu|storage|disk|voltage|sensor|system|firmware|bios
	Name     string    `json:"name"`            //
	State    State     `json:"state"`           //
	Value    *float64  `json:"value,omitempty"` // numeric reading, if any
	Unit     string    `json:"unit,omitempty"`  //
	Text     string    `json:"text,omitempty"`  // non-numeric reading / vendor status words
	WarnHigh *float64  `json:"warn_high,omitempty"`
	CritHigh *float64  `json:"crit_high,omitempty"`
	WarnLow  *float64  `json:"warn_low,omitempty"`
	CritLow  *float64  `json:"crit_low,omitempty"`
	Observed time.Time `json:"observed_at"`
	Source   string    `json:"source"` // target id that produced it
}

// Event is one hardware event-log entry.
type Event struct {
	ID       string    `json:"id"`
	Time     time.Time `json:"time"`
	Severity string    `json:"severity"` // ok|warning|critical|info
	Message  string    `json:"message"`
	Source   string    `json:"source"`
}

// PowerSample is one point of the short power history.
type PowerSample struct {
	T     time.Time `json:"t"`
	Watts float64   `json:"w"`
}

// --- Targets and servers ---

// TargetStatus is the result of polling one hardware target (BMC/iDRAC/host).
// LastAttempt and LastSuccess differ after a failed poll: the items are then still those of LastSuccess.
type TargetStatus struct {
	TargetID    string    `json:"target_id"`
	Kind        string    `json:"kind"` // redfish|ipmi-local|ipmi-lan|host
	PolledBy    string    `json:"polled_by"`
	State       State     `json:"state"`
	LastAttempt time.Time `json:"last_attempt"`
	LastSuccess time.Time `json:"last_success"`
	Error       string    `json:"error,omitempty"` // never contains credentials
	Notes       []string  `json:"notes,omitempty"` // visible gaps, e.g. "Storage not read since ..."
	PowerOn     *bool     `json:"power_on,omitempty"`
	Model       string    `json:"model,omitempty"`
	Items       []Item    `json:"items"`
	Events      []Event   `json:"events,omitempty"`
	EventsTotal int       `json:"events_total,omitempty"`
}

// ServerStatus is everything known about one monitored server.
type ServerStatus struct {
	Server    string         `json:"server"`
	State     State          `json:"state"`
	Summary   string         `json:"summary"` // one line: the most important problem, or "Healthy"
	PowerW    *float64       `json:"power_w,omitempty"`
	Targets   []TargetStatus `json:"targets"`
	UpdatedAt time.Time      `json:"updated_at"`
}
