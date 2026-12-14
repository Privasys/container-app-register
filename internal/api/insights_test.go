// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE.

package api

import (
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/Privasys/container-app-register/internal/auth"
	"github.com/Privasys/container-app-register/internal/insights"
)

// Signed-in pages send usage reports; a role holding insights reads the
// counts, small ones held back.
func TestUsageReportsAreReadAsCounts(t *testing.T) {
	ts, srv, reg := newTestServerWith(t, func(p map[string]any) {
		for _, r := range p["roles"].([]any) {
			if role := r.(map[string]any); role["name"] == "operator" {
				role["permissions"] = append(role["permissions"].([]any), "insights")
			}
		}
	})
	srv.TrustSession = true
	store, err := insights.Open(t.TempDir(), 0)
	if err != nil {
		t.Fatal(err)
	}
	srv.Insights = store
	for sub, role := range map[string]string{"sub-clerk": "clerk", "sub-operator": "operator", "sub-registrar": "registrar"} {
		if _, err := reg.BootstrapMember(sub, role); err != nil {
			t.Fatal(err)
		}
	}
	srv.Ready(reg, auth.DevVerifier{})

	// The pages learn from the runtime config that reports are kept.
	resp, err := ts.Client().Get(ts.URL + "/app-config.js")
	if err != nil {
		t.Fatal(err)
	}
	config, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if !strings.Contains(string(config), `"insights":"register"`) {
		t.Errorf("the runtime config does not say reports are kept: %s", config)
	}

	send := func(n int, screen string) int {
		status, _ := call(t, ts, http.MethodPost, "/api/v1/insights/reports", "sub-clerk", fmt.Sprintf(
			`{"vocabulary":4,"build":"1.0.0","journey":"%032x","sequence":1,"dropped":0,"reports":[{"screen":%q,"revision":1,"view":"continuous","role":"clerk","band":"laptop","sequence":1,"visibleSeconds":3,"activeSeconds":1,"signals":[{"kind":"view","from":"page","to":"page","action":"none","outcome":"success","bucket":0,"count":1}]}]}`,
			n, screen))
		return status
	}
	for n := range 5 {
		if status := send(n, "/records"); status != http.StatusOK {
			t.Fatalf("send: %d", status)
		}
	}
	send(0, "/records") // the same batch again
	send(7, "/search")
	if status, _ := call(t, ts, http.MethodPost, "/api/v1/insights/reports", "sub-clerk", `{"vocabulary":4,"name":"Ana"}`); status != http.StatusBadRequest {
		t.Errorf("a report with an extra field answered %d", status)
	}

	status, out := call(t, ts, http.MethodGet, "/api/v1/insights?period=7d", "sub-operator", "")
	if status != http.StatusOK {
		t.Fatalf("read: %d %v", status, out)
	}
	rows := out["rows"].([]any)
	if len(rows) != 1 || rows[0].(map[string]any)["count"].(float64) != 5 {
		t.Errorf("rows %v", rows)
	}
	quality := out["quality"].(map[string]any)
	if quality["duplicates"].(float64) != 1 || quality["held"].(float64) != 1 {
		t.Errorf("quality %v", quality)
	}
	if strings.Contains(fmt.Sprint(out), "sub-clerk") {
		t.Error("the answer names a sender")
	}
	if status, _ := call(t, ts, http.MethodGet, "/api/v1/insights", "sub-registrar", ""); status != http.StatusForbidden {
		t.Errorf("a registrar without insights read them: %d", status)
	}
	if status, _ := call(t, ts, http.MethodGet, "/api/v1/insights?period=1y", "sub-operator", ""); status != http.StatusBadRequest {
		t.Errorf("an unknown period answered %d", status)
	}
}

// A register that keeps no usage reports says so.
func TestUsageReportsAreNotKeptWithoutAStore(t *testing.T) {
	ts, srv, reg := newTestServer(t)
	srv.TrustSession = true
	if _, err := reg.BootstrapMember("sub-clerk", "clerk"); err != nil {
		t.Fatal(err)
	}
	srv.Ready(reg, auth.DevVerifier{})
	if status, _ := call(t, ts, http.MethodPost, "/api/v1/insights/reports", "sub-clerk", `{}`); status != http.StatusNotFound {
		t.Errorf("answered %d", status)
	}
	resp, err := ts.Client().Get(ts.URL + "/app-config.js")
	if err != nil {
		t.Fatal(err)
	}
	config, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if strings.Contains(string(config), "insights") {
		t.Errorf("the runtime config asks for reports nobody keeps: %s", config)
	}
}
