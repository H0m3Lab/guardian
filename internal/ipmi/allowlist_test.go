package ipmi

import (
	"os"
	"regexp"
	"testing"
)

// The IPMI client can do far more than read (power control, user changes, raw commands, SEL clear).
// This test fails if ipmi.go calls any client method outside the read-only allowlist.
func TestOnlyReadOnlyClientCalls(t *testing.T) {
	src, err := os.ReadFile("ipmi.go")
	if err != nil {
		t.Fatal(err)
	}
	allowed := map[string]bool{
		// construction / session
		"WithTimeout": true, "Connect": true, "Close": true, "WithInterface": true,
		"WithCipherSuiteID": true, "WithMaxPrivilegeLevel": true, "WithRetry": true,
		// reads
		"GetSensors": true, "GetDCMIPowerReading": true, "GetChassisStatus": true,
		"GetSELInfo": true, "GetSELEntries": true,
	}
	re := regexp.MustCompile(`k\.c\.([A-Za-z0-9_]+)\(|\bc\.([A-Z][A-Za-z0-9_]+)\(`)
	for _, m := range re.FindAllStringSubmatch(string(src), -1) {
		name := m[1] + m[2]
		if !allowed[name] {
			t.Errorf("ipmi.go calls client method %q which is not on the read-only allowlist", name)
		}
	}
	for _, forbidden := range []string{"ChassisControl", "SetUser", "ClearSEL", "RawCommand", "SetChassis", "SetLan", "Exec("} {
		if regexp.MustCompile(regexp.QuoteMeta(forbidden)).Match(src) {
			t.Errorf("ipmi.go mentions forbidden operation %q", forbidden)
		}
	}
}
