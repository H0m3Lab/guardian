package redfish

import "time"

// timeNow is a fixed time, so test results never depend on the clock.
func timeNow() time.Time { return time.Date(2026, 11, 25, 12, 0, 0, 0, time.UTC) }
