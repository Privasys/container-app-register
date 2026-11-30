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
	for i, reference := range []string{"QH-0081", "QH-0082"} {
		p := clerk
		if i == 1 {
			p = another
		}
		_, err := h.reg.Propose(p, "register_owner", register.ProposeRequest{Payload: map[string]any{
			"kind": "company", "country": "FR", "name": "Harbour Holdings", "reference": reference,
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

	logs, err := h.reg.ListLogPage(auditor, register.LogFilter{Kinds: []string{model.KindTaskPropose}, Limit: 1}, true)
	if err != nil || logs.Total != 2 || logs.NextBefore == 0 || logs.Days[h.now.Format("2006-01-02")] != 2 {
		t.Fatalf("audit page: %+v %v", logs, err)
	}
	foreign := *auditor
	foreign.Tenant = "elsewhere"
	if _, err := h.reg.Transaction(&foreign, logs.Transactions[0].TxID); err == nil {
		t.Fatal("exact audit lookup returned a transaction in another tenant")
	}
}
