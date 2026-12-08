// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE.

package api

import (
	"net/http"
	"net/url"
	"testing"

	"github.com/Privasys/container-app-register/internal/auth"
)

// Why an invitation is withdrawn may be said in the query, as for the
// register's other withdrawals, or in a JSON body; the listing keeps it.
func TestAWithdrawalSaysWhy(t *testing.T) {
	ts, srv, reg := newTestServer(t)
	srv.TrustSession = true
	if _, err := reg.BootstrapMember("sub-olga", "operator"); err != nil {
		t.Fatal(err)
	}
	srv.Ready(reg, auth.DevVerifier{})
	issue := func() string {
		t.Helper()
		status, out := call(t, ts, http.MethodPost, "/api/v1/invites", "sub-olga", `{"role":"insurer"}`)
		if status != http.StatusOK {
			t.Fatalf("invite: %d %v", status, out)
		}
		return out["invite"].(map[string]any)["id"].(string)
	}
	byQuery, byBody := issue(), issue()
	if status, out := call(t, ts, http.MethodDelete, "/api/v1/invites/"+byQuery+"?reason="+url.QueryEscape("Issued twice."), "sub-olga", ""); status != http.StatusOK {
		t.Fatalf("withdraw with a reason in the query: %d %v", status, out)
	}
	if status, out := call(t, ts, http.MethodDelete, "/api/v1/invites/"+byBody, "sub-olga", `{"reason":"Wrong role."}`); status != http.StatusOK {
		t.Fatalf("withdraw with a reason in the body: %d %v", status, out)
	}
	_, list := call(t, ts, http.MethodGet, "/api/v1/invites", "sub-olga", "")
	want := map[string]string{byQuery: "Issued twice.", byBody: "Wrong role."}
	for _, raw := range list["invites"].([]any) {
		inv := raw.(map[string]any)
		if inv["status"] != "revoked" || inv["revoked_reason"] != want[inv["id"].(string)] || inv["revoked_by"] != "sub-olga" || inv["revoked_at"] == nil {
			t.Errorf("listed %v", inv)
		}
	}
}
