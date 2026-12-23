// Tests for Argv (drdaemon.go): the only place a DR command line is made.

package main

import (
	"strings"
	"testing"

	"github.com/H0m3Lab/guardian/internal/dr"
)

// Every allowed request gives exactly one known command line; anything else gives an error and no command.
func TestArgvOnlyFromEnum(t *testing.T) {
	ok := map[string]dr.Request{
		"standby-verify.sh":                {Action: dr.Drill},
		"promote.sh --planned --dry-run":   {Action: dr.DryRun, Mode: "planned"},
		"promote.sh --emergency --dry-run": {Action: dr.DryRun, Mode: "emergency"},
		"promote.sh --planned":             {Action: dr.Promote, Mode: "planned"},
		"promote.sh --emergency":           {Action: dr.Promote, Mode: "emergency"},
		"promote.sh --emergency --force":   {Action: dr.Promote, Mode: "emergency", Force: true},
		"demote.sh":                        {Action: dr.Demote},
	}
	for want, r := range ok {
		s, a, err := Argv(r, false)
		if err != nil || strings.TrimSpace(s+" "+strings.Join(a, " ")) != want {
			t.Errorf("%+v -> %s %v %v", r, s, a, err)
		}
	}
	if s, a, _ := Argv(dr.Request{Action: dr.Demote}, true); s+" "+strings.Join(a, " ") != "demote.sh --no-final-sync" {
		t.Error("no-sync demote")
	}
	for _, r := range []dr.Request{{Action: dr.Promote, Mode: "planned", Force: true}, {Action: dr.Promote}, {Action: dr.DryRun, Mode: "x; rm"},
		{Action: "seed"}, {Action: ""}} {
		if _, _, err := Argv(r, false); err == nil {
			t.Errorf("accepted %+v", r)
		}
	}
}
