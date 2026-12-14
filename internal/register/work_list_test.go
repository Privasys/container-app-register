// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE.

package register_test

import (
	"testing"

	"github.com/Privasys/container-app-register/internal/model"
	"github.com/Privasys/container-app-register/internal/register"
)

func TestWorkPagesKeepScopeAndOrder(t *testing.T) {
	h := newHarness(t)
	clerk := h.principal("clerk-one", "clerk")
	another := h.principal("clerk-two", "clerk")
	auditor := h.principal("auditor-one", "auditor")
	for i, reference := range []string{"PTY-1081", "PTY-1082"} {
		p := clerk
		if i == 1 {
			p = another
		}
		_, err := h.reg.Propose(p, "register_owner", register.ProposeRequest{Payload: map[string]any{
			"kind": "company", "country": "FR", "name": "Specimen Holdings", "reference": reference,
		}})
		if err != nil {
			t.Fatal(err)
		}
	}
	filter := register.TaskFilter{Workflows: []string{"register_owner"}, Order: "received", Limit: 1}
	own, err := h.reg.ListTaskPage(clerk, filter)
	if err != nil || own.Total != 1 || own.Count != 1 || own.NextOffset != nil || own.Tasks[0].ProposerSub != clerk.Sub {
		t.Fatalf("personal tasks: %+v %v", own, err)
	}
	first, err := h.reg.ListTaskPage(auditor, filter)
	if err != nil || first.Total != 2 || first.Count != 1 || first.NextOffset == nil {
		t.Fatalf("first page: %+v %v", first, err)
	}
	filter.Offset = *first.NextOffset
	second, err := h.reg.ListTaskPage(auditor, filter)
	if err != nil || second.Total != 2 || second.Count != 1 || first.Tasks[0].ID >= second.Tasks[0].ID || second.NextOffset != nil {
		t.Fatalf("second page: %+v %v", second, err)
	}
	filter.Offset, filter.Search = 0, second.Tasks[0].ID
	matching, err := h.reg.ListTaskPage(auditor, filter)
	if err != nil || matching.Total != 1 || matching.Tasks[0].ID != second.Tasks[0].ID {
		t.Fatalf("task search: %+v %v", matching, err)
	}

	logs, err := h.reg.ListLogPage(auditor, register.LogFilter{Kinds: []string{model.KindTaskPropose}, Limit: 1})
	if err != nil || logs.Total != 2 || logs.NextBefore == 0 || logs.TotalCapped {
		t.Fatalf("audit page: %+v %v", logs, err)
	}
	foreign := *auditor
	foreign.Tenant = "elsewhere"
	if _, err := h.reg.Transaction(&foreign, logs.Transactions[0].TxID); err == nil {
		t.Fatal("exact audit lookup returned a transaction in another tenant")
	}
}

// A paged task list shows an approver the proposals of the workflows the
// acting role decides, as reading one of them does, and no others.
func TestWorkPagesFollowTheWorkflowsTheRoleDecides(t *testing.T) {
	h := newHarness(t)
	clerk := h.principal("clerk-one", "clerk")
	if _, err := h.reg.Propose(clerk, "register_owner", register.ProposeRequest{Payload: map[string]any{
		"kind": "company", "country": "FR", "name": "Specimen Holdings", "reference": "PTY-1091",
	}}); err != nil {
		t.Fatal(err)
	}
	vehicle := h.vehicleByVIN("WVWZZZ1JZXW000001")
	flagged, err := h.reg.Propose(h.principal("police-1", "police"), "flag_stolen", register.ProposeRequest{
		ObjectID: vehicle,
		Payload:  map[string]any{"report_reference": "PR-2026-0912", "reported_on": "2026-08-20"},
	})
	if err != nil {
		t.Fatal(err)
	}
	// The filer decides the workflow too: listed once, not once per source.
	if own, err := h.reg.ListTaskPage(h.principal("police-1", "police"), register.TaskFilter{}); err != nil || own.Total != 1 || own.Count != 1 {
		t.Fatalf("a filer who also decides: %+v %v", own, err)
	}
	colleague := h.principal("police-2", "police")
	page, err := h.reg.ListTaskPage(colleague, register.TaskFilter{})
	if err != nil || page.Total != 1 || page.Tasks[0].ID != flagged.Task.ID {
		t.Fatalf("decided workflows: %+v %v", page, err)
	}
	if _, err := h.reg.Task(colleague, page.Tasks[0].ID); err != nil {
		t.Fatalf("the listed proposal could not be read: %v", err)
	}
	others, err := h.reg.ListTaskPage(colleague, register.TaskFilter{Workflows: []string{"register_owner"}})
	if err != nil || others.Total != 0 {
		t.Fatalf("a workflow the role does not decide: %+v %v", others, err)
	}
}

// A capped total says so, and paging carries on past it to the end.
func TestCappedTotalsKeepPaging(t *testing.T) {
	h := newHarness(t)
	defer register.SetListCap(2)()
	clerk := h.principal("clerk-one", "clerk")
	for _, reference := range []string{"PTY-1101", "PTY-1102", "PTY-1103", "PTY-1104", "PTY-1105"} {
		h.tick()
		if _, err := h.reg.Propose(clerk, "register_owner", register.ProposeRequest{Payload: map[string]any{
			"kind": "company", "country": "FR", "name": "Specimen Holdings", "reference": reference,
		}}); err != nil {
			t.Fatal(err)
		}
	}
	auditor := h.principal("auditor-one", "auditor")
	filter := register.TaskFilter{Workflows: []string{"register_owner"}, Limit: 2}
	seen := map[string]bool{}
	for pages := 0; ; pages++ {
		page, err := h.reg.ListTaskPage(auditor, filter)
		if err != nil || pages > 5 {
			t.Fatalf("page %d: %+v %v", pages, page, err)
		}
		if pages == 0 && (!page.TotalCapped || page.Total != 2) {
			t.Errorf("first page total %d, capped %v", page.Total, page.TotalCapped)
		}
		for _, task := range page.Tasks {
			seen[task.ID] = true
		}
		if page.NextOffset == nil {
			break
		}
		filter.Offset = *page.NextOffset
	}
	if len(seen) != 5 {
		t.Errorf("paged through %d of 5 proposals", len(seen))
	}
	records, total, capped, err := h.reg.ListObjectsWithCount(auditor, register.ListFilter{Class: "owner", Limit: 1})
	if err != nil || len(records) != 1 || total != 2 || !capped {
		t.Errorf("records: %d, total %d, capped %v, %v", len(records), total, capped, err)
	}
}
