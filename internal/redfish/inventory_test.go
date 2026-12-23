// Tests that an inventory pass that failed or ran out of time is an error, never an empty or partial inventory.

package redfish

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestInventoryFailsInsteadOfReturningEmpty(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/redfish/v1/UpdateService/FirmwareInventory" {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		w.Write([]byte(`{}`))
	}))
	defer srv.Close()
	c, _ := New(srv.URL, "reader", "fake-test-secret-0001", "")
	items, err := CollectInventory(context.Background(), c, Paths{System: "/redfish/v1/Systems/1"}, "t", timeNow(), []string{"BootMode"})
	if err == nil || items != nil {
		t.Fatalf("expected a failed pass, got items=%v err=%v", items, err)
	}
}

func TestInventoryTimeoutIsAFailure(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/redfish/v1/UpdateService/FirmwareInventory" {
			w.Write([]byte(`{"Members":[{"@odata.id":"/redfish/v1/UpdateService/FirmwareInventory/Installed-1"},{"@odata.id":"/redfish/v1/UpdateService/FirmwareInventory/Installed-2"}]}`))
			return
		}
		time.Sleep(300 * time.Millisecond)
		w.Write([]byte(`{"Name":"BIOS","Version":"1"}`))
	}))
	defer srv.Close()
	c, _ := New(srv.URL, "reader", "fake-test-secret-0001", "")
	ctx, cancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
	defer cancel()
	if _, err := CollectInventory(ctx, c, Paths{System: "/redfish/v1/Systems/1"}, "t", timeNow(), nil); err == nil {
		t.Fatal("a pass that ran out of time must not count as complete")
	}
}

// A failed BIOS read must show as a gap. A BMC that has no BIOS settings (404) is no gap.
func TestFailedBIOSReadIsShown(t *testing.T) {
	for code, want := range map[int]int{http.StatusInternalServerError: 1, http.StatusNotFound: 0} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/redfish/v1/Systems/1/Bios" {
				w.WriteHeader(code)
				return
			}
			w.Write([]byte(`{}`))
		}))
		c, _ := New(srv.URL, "reader", "fake-test-secret-0001", "")
		items, err := CollectInventory(context.Background(), c, Paths{System: "/redfish/v1/Systems/1"}, "t", timeNow(), []string{"BootMode"})
		srv.Close()
		n := 0
		for _, it := range items {
			if it.Kind == "bios" {
				n++
			}
		}
		if err != nil || n != want {
			t.Errorf("HTTP %d: %d bios notes, want %d (%v)", code, n, want, err)
		}
	}
}
