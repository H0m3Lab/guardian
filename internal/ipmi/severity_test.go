// Tests how the BMC's words for an event are read.

package ipmi

import "testing"

func TestSeverityWords(t *testing.T) {
	for in, want := range map[string]string{"Critical": "critical", "Non-recoverable": "critical", "Non-critical": "warning",
		"Warning": "warning", "OK": "ok", "Informational": "info"} {
		if got := severity(in); got != want {
			t.Errorf("%s: %q, want %q", in, got, want)
		}
	}
}
