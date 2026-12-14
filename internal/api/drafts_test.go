// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE.

package api

import (
	"fmt"
	"net/http"
	"strings"
	"testing"

	"github.com/Privasys/container-app-register/internal/auth"
	"github.com/Privasys/container-app-register/internal/drafts"
	"github.com/Privasys/container-app-register/internal/register"
)

func TestADraftIsWrittenOverTimeAndSubmittedOnce(t *testing.T) {
	ts, srv, reg := newTestServer(t)
	srv.TrustSession = true
	store, err := drafts.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	srv.Drafts = store
	if _, err := reg.BootstrapMember("sub-clerk", "clerk"); err != nil {
		t.Fatal(err)
	}
	srv.Ready(reg, auth.DevVerifier{})

	status, out := call(t, ts, http.MethodPost, "/api/v1/drafts", "sub-clerk",
		`{"workflow":"register_owner","title":"A new owner","payload":{"kind":"company"}}`)
	if status != http.StatusOK {
		t.Fatalf("create: %d %v", status, out)
	}
	id := out["draft"].(map[string]any)["id"].(string)

	status, out = call(t, ts, http.MethodPut, "/api/v1/drafts/"+id, "sub-clerk",
		`{"revision":1,"title":"A new owner","payload":{"kind":"company","country":"FR"}}`)
	if status != http.StatusOK || out["draft"].(map[string]any)["revision"].(float64) != 2 {
		t.Fatalf("save: %d %v", status, out)
	}
	if status, _ := call(t, ts, http.MethodPut, "/api/v1/drafts/"+id, "sub-clerk", `{"revision":1,"payload":{}}`); status != http.StatusConflict {
		t.Errorf("a stale save answered %d", status)
	}
	if status, _ := call(t, ts, http.MethodGet, "/api/v1/drafts/"+id, "sub-nobody", ""); status == http.StatusOK {
		t.Error("someone else read the draft")
	}

	// Incomplete, the proposal is refused and the draft stays.
	if status, _ := call(t, ts, http.MethodPost, "/api/v1/drafts/"+id+"/submit", "sub-clerk", `{"revision":2}`); status != http.StatusBadRequest {
		t.Errorf("an incomplete draft was submitted: %d", status)
	}
	call(t, ts, http.MethodPut, "/api/v1/drafts/"+id, "sub-clerk",
		`{"revision":2,"title":"A new owner","payload":{"kind":"company","country":"FR","name":"Dupont Holdings","reference":"QH-0001"}}`)
	status, out = call(t, ts, http.MethodPost, "/api/v1/drafts/"+id+"/submit", "sub-clerk", `{"revision":3}`)
	if status != http.StatusOK || out["object_id"] == nil {
		t.Fatalf("submit: %d %v", status, out)
	}
	if status, _ := call(t, ts, http.MethodGet, "/api/v1/drafts/"+id, "sub-clerk", ""); status != http.StatusNotFound {
		t.Errorf("a submitted draft is still there: %d", status)
	}
	if status, out := call(t, ts, http.MethodPost, "/api/v1/drafts", "sub-clerk", `{"workflow":"flag_stolen"}`); status != http.StatusForbidden {
		t.Errorf("a clerk drafted for a workflow they may not propose: %d %v", status, fmt.Sprint(out))
	}
}

// Colleagues share their organisation's drafts, and see who started each
// and who last saved it, by name.
func TestADraftNamesWhoStartedAndLastSavedIt(t *testing.T) {
	ts, srv, reg := newTestServer(t)
	srv.TrustSession = true
	store, err := drafts.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	srv.Drafts = store
	for _, sub := range []string{"sub-clerk-1", "sub-clerk-2"} {
		if _, err := reg.BootstrapMember(sub, "clerk"); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := reg.SeeIdentity("sub-clerk-1", "", "Ana North"); err != nil {
		t.Fatal(err)
	}
	if _, err := reg.SeeIdentity("sub-clerk-2", "", "Rhys South"); err != nil {
		t.Fatal(err)
	}
	srv.Ready(reg, auth.DevVerifier{})

	// Without an organisation a draft is its author's own; the names are
	// served to them as to colleagues.
	status, out := call(t, ts, http.MethodPost, "/api/v1/drafts", "sub-clerk-1", `{"workflow":"register_owner","payload":{}}`)
	if status != http.StatusOK {
		t.Fatalf("create: %d %v", status, out)
	}
	id := out["draft"].(map[string]any)["id"].(string)
	status, out = call(t, ts, http.MethodGet, "/api/v1/drafts", "sub-clerk-1", "")
	listed := out["drafts"].([]any)
	if status != http.StatusOK || len(listed) != 1 {
		t.Fatalf("list: %d %v", status, out)
	}
	d := listed[0].(map[string]any)
	if d["created_by_display"] != "Ana North" || d["updated_by_display"] != "Ana North" || d["updated_by"] != "sub-clerk-1" {
		t.Errorf("the draft is listed as %v", d)
	}
	status, out = call(t, ts, http.MethodGet, "/api/v1/drafts/"+id, "sub-clerk-1", "")
	if d := out["draft"].(map[string]any); status != http.StatusOK || d["updated_by_display"] != "Ana North" || d["workflow"] != "register_owner" {
		t.Errorf("the draft reads as %d %v", status, out)
	}

	// Someone else's drafts are not listed to them, names included.
	status, out = call(t, ts, http.MethodGet, "/api/v1/drafts", "sub-clerk-2", "")
	if status != http.StatusOK || len(out["drafts"].([]any)) != 0 {
		t.Errorf("another clerk lists %d %v", status, out)
	}
}

// Two colleagues of one firm write the same draft at once: saves of
// different sections merge; a save over a section the other saved since is
// refused with who saved it and when; a save by revision works as before.
func TestColleaguesWritingOneDraftAreToldOnlyWhenTheirSectionsCross(t *testing.T) {
	ts, srv, reg := newTestServerWith(t, func(p map[string]any) {
		p["organisations"] = map[string]any{"class": "owner"}
	})
	srv.TrustSession = true
	store, err := drafts.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	srv.Drafts = store
	operator, err := reg.Pack().Model().Resolve(&auth.Identity{Sub: "sub-op", Roles: []string{"register:operator"}}, "gov", "operator")
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := reg.RecordOrganisation(operator, map[string]any{
		"reference": "ORG-FIRM", "kind": "company", "country": "FR", "name": "A Firm",
	}); err != nil {
		t.Fatal(err)
	}
	for sub, name := range map[string]string{"sub-ana": "Ana North", "sub-rhys": "Rhys South"} {
		inv, secret, err := reg.Invite(operator, register.InviteRequest{Role: "clerk", Organisation: "ORG-FIRM"})
		if err != nil {
			t.Fatal(err)
		}
		if _, _, err := reg.RedeemInvite("gov", sub, inv.ID, secret); err != nil {
			t.Fatal(err)
		}
		if _, err := reg.SeeIdentity(sub, "", name); err != nil {
			t.Fatal(err)
		}
	}
	srv.Ready(reg, auth.DevVerifier{})

	status, out := call(t, ts, http.MethodPost, "/api/v1/drafts", "sub-ana",
		`{"workflow":"register_owner","title":"A new owner","payload":{"kind":"company","name":"Dupont"}}`)
	if status != http.StatusOK {
		t.Fatalf("create: %d %v", status, out)
	}
	id := out["draft"].(map[string]any)["id"].(string)

	// Both open it; the sections are served with their versions.
	status, out = call(t, ts, http.MethodGet, "/api/v1/drafts/"+id, "sub-rhys", "")
	sections, _ := out["draft"].(map[string]any)["sections"].(map[string]any)
	if status != http.StatusOK || sections["name"].(map[string]any)["version"].(float64) != 1 ||
		sections["name"].(map[string]any)["updated_by_display"] != "Ana North" {
		t.Fatalf("a colleague reads the draft as %d %v", status, out)
	}

	opened := out["draft"].(map[string]any)["revision"].(float64)

	// A section that is not a property, or evidence the workflow does not
	// ask for, is refused.
	for _, body := range []string{
		`{"sections":{"colour":0},"payload":{"colour":"red"}}`,
		`{"sections":{},"evidence_sections":{"proof":0},"evidence":{"proof":"` + strings.Repeat("a", 64) + `"}}`,
	} {
		if status, out := call(t, ts, http.MethodPut, "/api/v1/drafts/"+id, "sub-ana", body); status != http.StatusBadRequest {
			t.Errorf("%s answered %d %v", body, status, out)
		}
	}

	// Different sections: both saves succeed, and merge.
	if status, out := call(t, ts, http.MethodPut, "/api/v1/drafts/"+id, "sub-ana",
		`{"sections":{"name":1},"payload":{"name":"Dupont Holdings"}}`); status != http.StatusOK {
		t.Fatalf("ana's save: %d %v", status, out)
	}
	// A whole save of the draft as it was opened is now stale.
	if status, out := call(t, ts, http.MethodPut, "/api/v1/drafts/"+id, "sub-rhys",
		fmt.Sprintf(`{"revision":%d,"payload":{"kind":"company","name":"Dupont"}}`, int(opened))); status != http.StatusConflict {
		t.Fatalf("a whole save over a section save answered %d %v", status, out)
	}
	status, out = call(t, ts, http.MethodPut, "/api/v1/drafts/"+id, "sub-rhys",
		`{"sections":{"country":0},"payload":{"country":"FR"}}`)
	if status != http.StatusOK {
		t.Fatalf("rhys's save: %d %v", status, out)
	}
	d := out["draft"].(map[string]any)
	payload := d["payload"].(map[string]any)
	if payload["name"] != "Dupont Holdings" || payload["country"] != "FR" || payload["kind"] != "company" || d["title"] != "A new owner" {
		t.Errorf("the saves did not merge: %v", d)
	}

	// The same section: the second is refused, told who saved it and when,
	// and served the draft as it now stands.
	if status, out := call(t, ts, http.MethodPut, "/api/v1/drafts/"+id, "sub-rhys",
		`{"sections":{"name":2},"payload":{"name":"Dupont SA"}}`); status != http.StatusOK {
		t.Fatalf("rhys's second save: %d %v", status, out)
	}
	status, out = call(t, ts, http.MethodPut, "/api/v1/drafts/"+id, "sub-ana",
		`{"sections":{"name":2},"payload":{"name":"Dupont Ltd"}}`)
	if status != http.StatusConflict {
		t.Fatalf("a save over a newer section answered %d %v", status, out)
	}
	conflicts, _ := out["conflicts"].([]any)
	if len(conflicts) != 1 {
		t.Fatalf("the refusal says %v", out)
	}
	c := conflicts[0].(map[string]any)
	if c["section"] != "name" || c["updated_by"] != "sub-rhys" || c["updated_by_display"] != "Rhys South" ||
		c["updated_at"] == nil || c["version"].(float64) != 3 {
		t.Errorf("the conflict names %v", c)
	}
	if out["draft"].(map[string]any)["payload"].(map[string]any)["name"] != "Dupont SA" {
		t.Errorf("the refusal serves %v", out["draft"])
	}

	// A save by revision alone replaces the whole draft as before, and a
	// stale one is refused with who saved last.
	revision := out["draft"].(map[string]any)["revision"].(float64)
	if status, out := call(t, ts, http.MethodPut, "/api/v1/drafts/"+id, "sub-ana",
		fmt.Sprintf(`{"revision":%d,"title":"Whole","payload":{"kind":"company"}}`, int(revision))); status != http.StatusOK ||
		len(out["draft"].(map[string]any)["payload"].(map[string]any)) != 1 {
		t.Fatalf("a whole save: %d %v", status, out)
	}
	status, out = call(t, ts, http.MethodPut, "/api/v1/drafts/"+id, "sub-rhys",
		fmt.Sprintf(`{"revision":%d,"payload":{}}`, int(revision)))
	if status != http.StatusConflict || out["updated_by_display"] != "Ana North" || out["conflicts"] != nil {
		t.Errorf("a stale whole save answered %d %v", status, out)
	}
}

// A page of drafts may hold several workflows, as a page of tasks does.
func TestAPageOfDraftsHoldsEveryWorkflowAskedFor(t *testing.T) {
	ts, srv, reg := newTestServer(t)
	srv.TrustSession = true
	store, err := drafts.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	srv.Drafts = store
	if _, err := reg.BootstrapMember("sub-clerk", "clerk"); err != nil {
		t.Fatal(err)
	}
	srv.Ready(reg, auth.DevVerifier{})
	for _, workflow := range []string{"register_owner", "first_registration", "scrappage"} {
		if status, out := call(t, ts, http.MethodPost, "/api/v1/drafts", "sub-clerk", `{"workflow":"`+workflow+`","payload":{}}`); status != http.StatusOK {
			t.Fatalf("create %s: %d %v", workflow, status, out)
		}
	}
	status, out := call(t, ts, http.MethodGet, "/api/v1/drafts?paged=true&workflow=register_owner&workflow=first_registration", "sub-clerk", "")
	if status != http.StatusOK || out["total"].(float64) != 2 {
		t.Fatalf("paged: %d %v", status, out)
	}
	for _, d := range out["drafts"].([]any) {
		if w := d.(map[string]any)["workflow"]; w != "register_owner" && w != "first_registration" {
			t.Errorf("a %v draft was listed", w)
		}
	}
	if status, _ := call(t, ts, http.MethodGet, "/api/v1/drafts?paged=true&workflow=register_owner&workflow=flag_stolen", "sub-clerk", ""); status != http.StatusForbidden {
		t.Errorf("a workflow the clerk may not draft was listed: %d", status)
	}
}

// The list of drafts carries the payload properties the workflow names, and
// nothing else of the payload.
func TestTheDraftListCarriesTheNamedFields(t *testing.T) {
	ts, srv, reg := newTestServerWith(t, func(p map[string]any) {
		for _, w := range p["workflows"].([]any) {
			if w := w.(map[string]any); w["name"] == "register_owner" {
				w["draft_list_fields"] = []any{"reference", "kind"}
			}
		}
	})
	srv.TrustSession = true
	store, err := drafts.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	srv.Drafts = store
	if _, err := reg.BootstrapMember("sub-clerk", "clerk"); err != nil {
		t.Fatal(err)
	}
	srv.Ready(reg, auth.DevVerifier{})

	call(t, ts, http.MethodPost, "/api/v1/drafts", "sub-clerk",
		`{"workflow":"register_owner","title":"Dupont","payload":{"reference":"PTY-1001","kind":"company","name":"Specimen Holdings"}}`)
	call(t, ts, http.MethodPost, "/api/v1/drafts", "sub-clerk",
		`{"workflow":"register_owner","title":"Blank","payload":{"country":"FR"}}`)
	status, out := call(t, ts, http.MethodGet, "/api/v1/drafts", "sub-clerk", "")
	listed, _ := out["drafts"].([]any)
	if status != http.StatusOK || len(listed) != 2 {
		t.Fatalf("list: %d %v", status, out)
	}
	for _, d := range listed {
		d := d.(map[string]any)
		summary, ok := d["summary"].(map[string]any)
		if !ok || d["payload"] != nil {
			t.Errorf("the draft is listed as %v", d)
			continue
		}
		switch d["title"] {
		case "Dupont":
			if len(summary) != 2 || summary["reference"] != "PTY-1001" || summary["kind"] != "company" {
				t.Errorf("the summary is %v", summary)
			}
		default:
			if len(summary) != 0 {
				t.Errorf("a draft without the fields is summarised as %v", summary)
			}
		}
	}
	if status, out := call(t, ts, http.MethodGet, "/api/v1/drafts", "sub-nobody", ""); status == http.StatusOK && len(out["drafts"].([]any)) != 0 {
		t.Errorf("someone else lists %v", out)
	}
}
