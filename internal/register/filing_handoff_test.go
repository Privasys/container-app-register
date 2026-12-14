// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE.

package register_test

import (
	"encoding/json"
	"errors"
	"testing"

	"github.com/Privasys/container-app-register/internal/register"
)

// returnedFiling files flag_stolen as sub and has the registrar return it.
func returnedFiling(t *testing.T, h *harness, sub, reference string) string {
	t.Helper()
	h.tick()
	out, err := h.reg.Propose(h.principal(sub, "police"), "flag_stolen", register.ProposeRequest{
		ObjectID: h.vehicleByVIN("WVWZZZ1JZXW000001"),
		Payload:  map[string]any{"report_reference": reference},
	})
	if err != nil {
		t.Fatalf("%s files: %v", sub, err)
	}
	h.tick()
	if _, err := h.reg.Return(h.principal("registrar-1", "registrar"), out.Task.ID, "Which report?"); err != nil {
		t.Fatal(err)
	}
	return out.Task.ID
}

func resumable(t *testing.T, h *harness, sub, id string) bool {
	t.Helper()
	_, err := h.reg.ResumableTask(h.principal(sub, "police"), id)
	if err != nil && !errors.Is(err, register.ErrUnavailableReturn) {
		t.Fatalf("%s resuming %s: %v", sub, id, err)
	}
	return err == nil
}

func listedFilings(t *testing.T, h *harness, sub string) map[string]bool {
	t.Helper()
	page, err := h.reg.ListFilingWork(h.principal(sub, "police"), []string{"flag_stolen"}, true, 0, 50)
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]bool{}
	for _, task := range page.Tasks {
		out[task.ID] = true
	}
	if page.Total != len(out) {
		t.Errorf("%s: total %d for %d filings", sub, page.Total, len(out))
	}
	return out
}

// A returned filing passes to the filer's colleagues in the organisation
// it was filed for, and to nobody outside it: not a member of another
// organisation, and not someone who holds the role with no organisation.
func TestAReturnedFilingPassesOnlyToColleagues(t *testing.T) {
	h := policeFilingHarness(t)
	if _, err := h.reg.BootstrapMember("sub-alone", "police"); err != nil {
		t.Fatal(err)
	}
	id := returnedFiling(t, h, "sub-north-1", "PR-1")

	if !resumable(t, h, "sub-north-2", id) || !listedFilings(t, h, "sub-north-2")[id] {
		t.Fatal("a colleague could not take up the returned filing")
	}
	for _, other := range []string{"sub-south-1", "sub-alone"} {
		if resumable(t, h, other, id) || listedFilings(t, h, other)[id] {
			t.Errorf("%s took up another organisation's filing", other)
		}
	}
}

// Once the organisation no longer holds the role, its members no longer
// take up each other's filings in it; the filer still may.
func TestAFilingStaysWithTheFilerWhenTheOrganisationLosesTheRole(t *testing.T) {
	h := policeFilingHarness(t)
	id := returnedFiling(t, h, "sub-north-1", "PR-1")
	h.tick()
	if _, err := h.reg.WithdrawOrganisationRole(h.principal("operator-1", "operator"), "ORG-NORTH", "police", "Contract ended"); err != nil {
		t.Fatal(err)
	}
	if resumable(t, h, "sub-north-2", id) {
		t.Error("a colleague took up a filing in a role the organisation no longer holds")
	}
}

// A filing made under the filer's own grant of the role stays theirs, though
// they belong to an organisation that holds the same role.
func TestAFilingUnderAPersonalGrantStaysWithTheFiler(t *testing.T) {
	h := policeFilingHarness(t)
	if _, err := h.reg.BootstrapMember("sub-north-3", "police"); err != nil {
		t.Fatal(err)
	}
	join(t, h, "sub-north-1", "sub-north-3", register.InviteRequest{Organisation: "ORG-NORTH"})
	personal := returnedFiling(t, h, "sub-north-3", "PR-3")
	shared := returnedFiling(t, h, "sub-north-1", "PR-1")

	if !resumable(t, h, "sub-north-3", personal) {
		t.Fatal("the filer could not take up their own filing")
	}
	if resumable(t, h, "sub-north-2", personal) || listedFilings(t, h, "sub-north-2")[personal] {
		t.Error("a colleague took up a filing made under a personal grant")
	}
	if !resumable(t, h, "sub-north-3", shared) {
		t.Error("the filing made under the organisation's role should still pass to colleagues")
	}
}

// A role cleared to read a class but not its personal data may not search
// that class's private field.
func TestPrivateSearchNeedsPersonalDataClearance(t *testing.T) {
	var doc map[string]any
	if err := json.Unmarshal(carPackWithOrganisations(t), &doc); err != nil {
		t.Fatal(err)
	}
	for _, entry := range doc["classes"].([]any) {
		if class := entry.(map[string]any); class["name"] == "owner" {
			name := class["schema"].(map[string]any)["properties"].(map[string]any)["name"].(map[string]any)
			name["x-register"].(map[string]any)["private_search"] = true
		}
	}
	raw, _ := json.Marshal(doc)
	h := newHarnessWith(t, t.TempDir(), raw)
	filter := register.PrivateSearchFilter{Class: "owner", Text: "specimen"}
	if page, err := h.reg.SearchPrivate(t.Context(), h.principal("registrar-1", "registrar"), filter); err != nil || len(page.Records) == 0 {
		t.Fatalf("a cleared role searches: %+v %v", page, err)
	}
	// The auditor reads every class, but no personal data.
	auditor := h.principal("auditor-1", "auditor")
	if _, err := h.reg.SearchPrivate(t.Context(), auditor, filter); err == nil {
		t.Error("a role without personal-data clearance searched a private field")
	}
	if got := h.reg.PrivateSearchClasses(auditor); len(got) != 0 {
		t.Errorf("the auditor is offered private search of %v", got)
	}
}

// A linked name is served only from a record within the caller's scope.
func TestLinkedNamesKeepTheRecordScope(t *testing.T) {
	h := newHarnessWith(t, t.TempDir(), carPackWithOrganisations(t))
	recordOrganisations(t, h, "ORG-NORTH", "ORG-SOUTH")
	join(t, h, "operator-1", "sub-north-1", register.InviteRequest{Role: "police", Organisation: "ORG-NORTH"})
	links, err := register.ParseProjectionLinks([]string{"org:ref:owner"})
	if err != nil {
		t.Fatal(err)
	}
	list := []register.ObjectSummary{
		{Projection: map[string]any{"ref": "ORG-NORTH"}},
		{Projection: map[string]any{"ref": "ORG-SOUTH"}},
	}
	if err := h.reg.LinkObjectSummaries(h.principal("sub-north-1", "police"), list, links); err != nil {
		t.Fatal(err)
	}
	if list[0].Links["org"] == nil {
		t.Error("the caller's own organisation was not linked")
	}
	if list[1].Links["org"] != nil {
		t.Errorf("a record outside the caller's scope was linked: %v", list[1].Links["org"])
	}
}
