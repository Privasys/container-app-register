// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE.

package register_test

import (
	"encoding/json"
	"testing"

	"github.com/Privasys/container-app-register/internal/model"
	"github.com/Privasys/container-app-register/internal/register"
)

// A colleague of the organisation that filed a proposal reads it, as they
// may resume it once returned; a member of another organisation acting in
// the same role does not.
func TestAColleagueOfTheFilingOrganisationReadsItsProposal(t *testing.T) {
	h := policeFilingHarness(t)
	h.tick()
	out, err := h.reg.Propose(h.principal("sub-north-1", "police"), "flag_stolen", register.ProposeRequest{
		ObjectID: h.vehicleByVIN("WVWZZZ1JZXW000001"),
		Payload:  map[string]any{"report_reference": "PR-1"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if got, err := h.reg.Task(h.principal("sub-north-2", "police"), out.Task.ID); err != nil || got.ID != out.Task.ID {
		t.Fatalf("the colleague reads %v, %v", got, err)
	}
	if _, err := h.reg.Task(h.principal("sub-south-1", "police"), out.Task.ID); err == nil {
		t.Fatal("another organisation's member read the proposal")
	}
}

// A proposal filed again in answer to a returned one names it when read on
// its own, as it does in the list.
func TestAFilingAgainNamesTheReturnItAnswers(t *testing.T) {
	h := policeFilingHarness(t)
	h.tick()
	filer := h.principal("sub-north-1", "police")
	vehicle := h.vehicleByVIN("WVWZZZ1JZXW000001")
	first, err := h.reg.Propose(filer, "flag_stolen", register.ProposeRequest{ObjectID: vehicle, Payload: map[string]any{"report_reference": "PR-1"}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := h.reg.Return(h.principal("registrar-1", "registrar"), first.Task.ID, "Which report?"); err != nil {
		t.Fatal(err)
	}
	again, err := h.reg.Propose(filer, "flag_stolen", register.ProposeRequest{ObjectID: vehicle, Payload: map[string]any{"report_reference": "PR-2"},
		Refs: []model.Ref{{Type: model.RefSupersedes, Target: first.Task.ID}}})
	if err != nil {
		t.Fatal(err)
	}
	got, err := h.reg.Task(filer, again.Task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(got.Supersedes) != 1 || got.Supersedes[0] != first.Task.ID {
		t.Fatalf("supersedes %v, want [%s]", got.Supersedes, first.Task.ID)
	}
}

// The police file flag_stolen and only the registrar decides it, so a
// police officer reads it only as the filer or the filer's colleague.
func policeFilingHarness(t *testing.T) *harness {
	t.Helper()
	var doc map[string]any
	if err := json.Unmarshal(carPackWithOrganisations(t), &doc); err != nil {
		t.Fatal(err)
	}
	for _, w := range doc["workflows"].([]any) {
		if wf := w.(map[string]any); wf["name"] == "flag_stolen" {
			wf["approve_roles"] = []any{"registrar"}
			wf["auto_approve"] = false
		}
	}
	pack, _ := json.Marshal(doc)
	h := newHarnessWith(t, t.TempDir(), pack)
	recordOrganisations(t, h, "ORG-NORTH", "ORG-SOUTH")
	join(t, h, "operator-1", "sub-north-1", register.InviteRequest{Role: "police", Organisation: "ORG-NORTH"})
	join(t, h, "sub-north-1", "sub-north-2", register.InviteRequest{Organisation: "ORG-NORTH"})
	join(t, h, "operator-1", "sub-south-1", register.InviteRequest{Role: "police", Organisation: "ORG-SOUTH"})
	return h
}
