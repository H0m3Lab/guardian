// Tests for the request path (GET only, paths, redirects, password in errors) and the sensor and storage passes,
// against a local fake BMC.

package redfish

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// The refusal must happen before the request leaves: the server counts what reaches it.
func TestTransportRefusesNonGET(t *testing.T) {
	hits := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { hits++ }))
	defer srv.Close()
	c, err := New(srv.URL, "u", "p", "")
	if err != nil {
		t.Fatal(err)
	}
	for _, m := range []string{http.MethodPost, http.MethodPatch, http.MethodPut, http.MethodDelete} {
		req, _ := http.NewRequest(m, srv.URL+"/redfish/v1/Systems", strings.NewReader("{}"))
		_, err := c.http.Do(req)
		if !errors.Is(err, ErrNotGET) {
			t.Errorf("%s: expected ErrNotGET, got %v", m, err)
		}
	}
	if hits != 0 {
		t.Fatalf("server received %d non-GET request(s)", hits)
	}
}

func TestGetRefusesPathsOutsideRedfish(t *testing.T) {
	c, _ := New("https://bmc.example", "u", "p", "")
	if err := c.Get(context.Background(), "/cgi-bin/x", &struct{}{}); err == nil {
		t.Fatal("expected refusal")
	}
}

func TestErrorsNeverContainPassword(t *testing.T) {
	err := scrub(errors.New(`Get "https://u:s3cret@host/x": dial tcp: refused s3cret`), "s3cret")
	if strings.Contains(err.Error(), "s3cret") {
		t.Fatal(err)
	}
}

// Answers shaped like an iDRAC8: roll-up critical while Health is OK, an empty fan slot, one failed power supply.
func TestCollectSensorsIDRAC8Shapes(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			t.Errorf("non-GET %s", r.Method)
		}
		switch r.URL.Path {
		case "/redfish/v1/Systems/System.Embedded.1":
			w.Write([]byte(`{"Model":"Example Server 1U","PowerState":"On","Status":{"Health":"OK","HealthRollup":"Critical"},
			 "MemorySummary":{"TotalSystemMemoryGiB":768,"Status":{"HealthRollup":"OK"}},
			 "ProcessorSummary":{"Count":2,"Model":"Xeon","Status":{"HealthRollup":"OK"}}}`))
		case "/redfish/v1/Chassis/System.Embedded.1/Thermal":
			w.Write([]byte(`{"Fans":[{"Name":"Fan1A","Reading":3240,"ReadingUnits":"RPM","LowerThresholdCritical":600,"Status":{"Health":"OK","State":"Enabled"}},
			 {"Name":"Fan9","Status":{"State":"Absent"}}],
			 "Temperatures":[{"Name":"Inlet","ReadingCelsius":19,"UpperThresholdCritical":47,"Status":{"Health":"OK","State":"Enabled"}}]}`))
		case "/redfish/v1/Chassis/System.Embedded.1/Power":
			w.Write([]byte(`{"PowerControl":[{"PowerConsumedWatts":172}],
			 "PowerSupplies":[{"Name":"PS1","LineInputVoltage":118,"Status":{"Health":"OK","State":"Enabled"}},{"Name":"PS2","Status":{"Health":"Critical","State":"Enabled"}}],
			 "Redundancy":[{"Mode":"N+m","Status":{"Health":"Warning"}}]}`))
		default:
			w.WriteHeader(404)
		}
	}))
	defer srv.Close()
	c, _ := New(srv.URL, "u", "p", "")
	p := Paths{System: "/redfish/v1/Systems/System.Embedded.1", Chassis: "/redfish/v1/Chassis/System.Embedded.1"}
	info, items, err := CollectSensors(context.Background(), c, p, "t", timeNow())
	if err != nil {
		t.Fatal(err)
	}
	if info.PowerOn == nil || !*info.PowerOn {
		t.Error("power state not read")
	}
	got := map[string]string{}
	for _, it := range items {
		got[it.Kind+"/"+it.Name] = string(it.State)
	}
	want := map[string]string{"system/Overall health": "critical", "fan/Fan1A": "ok", "temp/Inlet": "ok", "psu/PS2": "critical", "psu/PSU redundancy": "warning", "power/Power draw": "ok"}
	for k, v := range want {
		if got[k] != v {
			t.Errorf("%s = %q, want %q (all: %v)", k, got[k], v, got)
		}
	}
	if _, ok := got["fan/Fan9"]; ok {
		t.Error("absent fan should be skipped")
	}
}

// The second server stands for a host that would collect the password.
func TestRedirectNotFollowed(t *testing.T) {
	hits := 0
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { hits++; w.Write([]byte("{}")) }))
	defer other.Close()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, other.URL+"/redfish/v1/Systems", http.StatusFound)
	}))
	defer srv.Close()
	c, _ := New(srv.URL, "u", "p", "")
	if err := c.Get(context.Background(), "/redfish/v1/Systems", &struct{}{}); err == nil || hits != 0 {
		t.Fatalf("redirect followed: err=%v hits=%d", err, hits)
	}
}

// Tricks with "..", encoding, double slashes and other hosts are refused; normal links still work.
func TestPathStaysInRedfish(t *testing.T) {
	hits := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { hits++; w.Write([]byte("{}")) }))
	defer srv.Close()
	c, _ := New(srv.URL, "u", "p", "")
	for _, p := range []string{"/redfish/../admin", "/redfish/v1/../../x", "/redfish/%2e%2e/x", "/redfish//x", `/redfish/\..\x`, "/redfishy/v1", "http://192.0.2.1/redfish/"} {
		if err := c.Get(context.Background(), p, &struct{}{}); err == nil {
			t.Errorf("accepted %s", p)
		}
	}
	if hits != 0 {
		t.Fatalf("%d request(s) left", hits)
	}
	for _, p := range []string{"/redfish/v1", "/redfish/v1/", "/redfish/v1/Systems/System.Embedded.1?$top=1"} {
		if err := c.Get(context.Background(), p, &struct{}{}); err != nil {
			t.Errorf("refused %s: %v", p, err)
		}
	}
}

// Lists longer than maxMembers are refused, and a firmware entry that cannot be read shows up as a gap.
func TestEndlessListsAndFailedFirmwareAreNotSilent(t *testing.T) {
	many := strings.Repeat(`{"@odata.id":"/redfish/v1/x"},`, maxMembers) + `{"@odata.id":"/redfish/v1/x"}`
	body := `{"Members":[` + many + `]}`
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/x") {
			w.WriteHeader(500)
			return
		}
		w.Write([]byte(body))
	}))
	defer srv.Close()
	c, _ := New(srv.URL, "u", "p", "")
	if _, err := CollectStorage(context.Background(), c, Paths{System: "/redfish/v1/S"}, "t", timeNow()); err == nil {
		t.Fatal("endless storage list accepted")
	}
	if _, err := CollectInventory(context.Background(), c, Paths{}, "t", timeNow(), nil); err == nil {
		t.Fatal("endless firmware list accepted")
	}
	body = `{"Members":[{"@odata.id":"/redfish/v1/x"}]}`
	items, err := CollectInventory(context.Background(), c, Paths{}, "t", timeNow(), nil)
	if err != nil || len(items) != 1 || !strings.Contains(items[0].Text, "could not be read") {
		t.Fatalf("a failed read must show as a gap: %v %+v", err, items)
	}
}
