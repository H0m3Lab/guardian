// Tests for the import checks in actions.go.

package main

import (
	"testing"

	"github.com/H0m3Lab/guardian/internal/config"
)

// An imported settings file must not send a login saved on this server to another address.
func TestImportCannotRedirectCredential(t *testing.T) {
	bmc := config.Target{ID: "b", Type: "redfish", URL: "https://192.0.2.5", Credential: "bmc"}
	cur := &config.Config{Targets: []config.Target{bmc}}
	// "bmc" is stored and in use; "unused" is stored but no target uses it
	stored := func(n string) bool { return n == "bmc" || n == "unused" }
	try := func(m func(*config.Target)) error {
		t := bmc
		m(&t)
		return sameCredentialHosts(cur, &config.Config{Targets: []config.Target{t}}, stored)
	}
	if err := try(func(*config.Target) {}); err != nil {
		t.Fatal("unchanged target refused:", err)
	}
	if err := try(func(t *config.Target) { t.Credential, t.URL = "new", "https://192.0.2.8" }); err != nil {
		t.Fatal("target with a login not saved here refused:", err)
	}
	// each case changes one thing that would send the saved login somewhere else
	for what, m := range map[string]func(*config.Target){
		"other host":       func(t *config.Target) { t.URL = "https://192.0.2.66" },
		"plain http":       func(t *config.Target) { t.URL = "http://192.0.2.5" },
		"pin changed":      func(t *config.Target) { t.TLSSHA256 = "00" },
		"unused login":     func(t *config.Target) { t.Credential = "unused" },
		"ipmi, other host": func(t *config.Target) { t.Type, t.URL, t.Host = "ipmi-lan", "", "192.0.2.66" },
	} {
		if try(m) == nil {
			t.Errorf("%s accepted", what)
		}
	}
}
