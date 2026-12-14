// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE.

package register_test

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"

	"github.com/Privasys/container-app-register/internal/register"
)

func TestHistoryPagesPreserveDiffsAndResumeAcrossWrites(t *testing.T) {
	h := newHarness(t)
	clerk := h.principal("clerk-1", "clerk")
	registrar := h.principal("registrar-1", "registrar")
	const vin = "WVWZZZ1JZXW000001"
	vehicle := h.vehicleByVIN(vin)
	correct := func(colour string) {
		t.Helper()
		h.tick()
		payload := newVehicle(vin, "AA-123-AA")
		payload["colour"] = colour
		proposal, err := h.reg.Propose(clerk, "correction", register.ProposeRequest{
			ObjectID: vehicle, Payload: payload,
			Evidence: map[string]string{"correction_evidence": strings.Repeat("b", 64)},
		})
		if err != nil {
			t.Fatal(err)
		}
		h.tick()
		if _, err := h.reg.Decide(registrar, proposal.Task.ID, register.Decision{Approve: true}); err != nil {
			t.Fatal(err)
		}
	}
	correct("green")
	full, err := h.reg.History(registrar, vehicle)
	if err != nil || len(full) != 2 {
		t.Fatalf("history: %+v %v", full, err)
	}
	first, err := h.reg.PagedHistory(registrar, vehicle, register.HistoryFilter{Limit: 1})
	if err != nil || first.Count != 1 || first.NextBefore != 2 ||
		first.History[0].OlderVersion != 1 || !reflect.DeepEqual(first.History[0].Diff, full[0].Diff) {
		t.Fatalf("first page: %+v %v", first, err)
	}
	correct("white")
	second, err := h.reg.PagedHistory(registrar, vehicle, register.HistoryFilter{Before: first.NextBefore, Limit: 1})
	if err != nil || second.Count != 1 || second.NextBefore != 0 ||
		second.History[0].Version.Version != 1 || len(second.History[0].Diff) != 0 {
		t.Fatalf("second page: %+v %v", second, err)
	}
	exact, err := h.reg.PagedHistory(registrar, vehicle, register.HistoryFilter{Version: 2})
	if err != nil || exact.Count != 1 || exact.NextBefore != 0 || !reflect.DeepEqual(first.History[0], exact.History[0]) {
		t.Fatalf("exact version: %+v %v", exact, err)
	}
	missing, err := h.reg.PagedHistory(registrar, vehicle, register.HistoryFilter{Version: 4})
	if err != nil || missing.Count != 0 || len(missing.History) != 0 {
		t.Fatalf("missing version: %+v %v", missing, err)
	}
	insurer := h.principal("insurer-1", "insurer")
	owner := h.ownerByReference("PTY-0001")
	if _, err := h.reg.PagedHistory(insurer, owner, register.HistoryFilter{Version: 1}); err == nil {
		t.Fatal("insurer read a private owner record")
	}
}

func TestPrivateSearchUsesTheActingRoleAndRecordScope(t *testing.T) {
	var doc map[string]any
	if err := json.Unmarshal(carPackWithOrganisations(t), &doc); err != nil {
		t.Fatal(err)
	}
	for _, entry := range doc["classes"].([]any) {
		class := entry.(map[string]any)
		if class["name"] == "owner" {
			properties := class["schema"].(map[string]any)["properties"].(map[string]any)
			properties["name"].(map[string]any)["x-register"].(map[string]any)["private_search"] = true
		}
	}
	raw, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	h := newHarnessWith(t, t.TempDir(), raw)
	recordOrganisations(t, h, "ORG-NORTH", "ORG-SOUTH")
	join(t, h, "operator-1", "north", register.InviteRequest{Role: "police", Organisation: "ORG-NORTH"})

	filter := register.PrivateSearchFilter{Class: "owner", Text: "  organisation   org-", Limit: 1}
	north := h.principal("north", "police")
	scoped, err := h.reg.SearchPrivate(t.Context(), north, filter)
	if err != nil || len(scoped.Records) != 1 || scoped.NextAfter != "" ||
		scoped.Records[0].NaturalKey != "ORG-NORTH" || scoped.Records[0].Match != "Organisation ORG-NORTH" {
		t.Fatalf("scoped search: %+v %v", scoped, err)
	}
	if _, ok := scoped.Records[0].Projection["name"]; ok {
		t.Fatal("private name entered the ordinary projection")
	}

	registrar := h.principal("registrar-1", "registrar")
	first, err := h.reg.SearchPrivate(t.Context(), registrar, filter)
	if err != nil || len(first.Records) != 1 || first.NextAfter == "" {
		t.Fatalf("first page: %+v %v", first, err)
	}
	filter.After = first.NextAfter
	second, err := h.reg.SearchPrivate(t.Context(), registrar, filter)
	if err != nil || len(second.Records) != 1 || first.Records[0].ID == second.Records[0].ID {
		t.Fatalf("second page: %+v %v", second, err)
	}

	restricted := *registrar
	restricted.Acting = "insurer"
	if _, err := h.reg.SearchPrivate(t.Context(), &restricted, filter); err == nil {
		t.Fatal("search borrowed PII access from an inactive role")
	}
	foreign := *registrar
	foreign.Tenant = "other"
	filter.After = ""
	if page, err := h.reg.SearchPrivate(t.Context(), &foreign, filter); err != nil || len(page.Records) != 0 {
		t.Fatalf("foreign tenant results: %+v %v", page, err)
	}

	filter.Text = "alice"
	alice, err := h.reg.SearchPrivate(t.Context(), registrar, filter)
	if err != nil || len(alice.Records) != 1 {
		t.Fatalf("search before erasure: %+v %v", alice, err)
	}
	dpo := h.principal("dpo-1", "dpo")
	if _, err := h.reg.Erase(dpo, register.ErasureRequest{
		ObjectID: alice.Records[0].ID, PolicyID: "P01", Reason: "Subject request",
	}); err != nil {
		t.Fatal(err)
	}
	if erased, err := h.reg.SearchPrivate(t.Context(), registrar, filter); err != nil || len(erased.Records) != 0 {
		t.Fatalf("search after erasure: %+v %v", erased, err)
	}
}
