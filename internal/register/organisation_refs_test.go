// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE.

package register_test

import (
	"slices"
	"testing"

	"github.com/Privasys/container-app-register/internal/model"
	"github.com/Privasys/container-app-register/internal/register"
)

// Every change to an organisation's membership relates to the organisation,
// so its membership history can be read from the log by ref.
func TestMembershipChangesRelateToTheirOrganisation(t *testing.T) {
	h := newHarnessWith(t, t.TempDir(), carPackWithOrganisations(t))
	recordOrganisations(t, h, "ORG-NORTH", "ORG-SOUTH")
	operator := h.principal("operator-1", "operator")

	join(t, h, "operator-1", "sub-north-1", register.InviteRequest{Role: "police", Organisation: "ORG-NORTH"})
	join(t, h, "sub-north-1", "sub-north-2", register.InviteRequest{Organisation: "ORG-NORTH"})
	join(t, h, "sub-north-1", "sub-north-3", register.InviteRequest{Organisation: "ORG-NORTH"})
	join(t, h, "operator-1", "sub-south-1", register.InviteRequest{Role: "police", Organisation: "ORG-SOUTH"})
	admin := h.principal("sub-north-1", "police")
	h.tick()
	withdrawn, _, err := h.reg.Invite(admin, register.InviteRequest{Organisation: "ORG-NORTH"})
	if err != nil {
		t.Fatal(err)
	}
	h.tick()
	if _, err := h.reg.RevokeInvite(admin, withdrawn.ID, "Not needed."); err != nil {
		t.Fatal(err)
	}
	h.tick()
	if _, err := h.reg.SetOrganisationAdmin(admin, "ORG-NORTH", "sub-north-2", true); err != nil {
		t.Fatal(err)
	}
	h.tick()
	if _, err := h.reg.RemoveFromOrganisation(admin, "ORG-NORTH", "sub-north-3", "Left the force."); err != nil {
		t.Fatal(err)
	}
	h.tick()
	if _, err := h.reg.WithdrawOrganisationRole(operator, "ORG-NORTH", "police", "Disbanded."); err != nil {
		t.Fatal(err)
	}

	entries, err := h.reg.Log(operator, register.LogFilter{RefType: model.RefRelates, Target: "organisation:ORG-NORTH", Limit: 100})
	if err != nil {
		t.Fatal(err)
	}
	var kinds []string
	for _, e := range entries {
		kinds = append(kinds, e.Envelope.Kind)
		if slices.Contains(e.Envelope.Refs, model.Ref{Type: model.RefRelates, Target: "organisation:ORG-SOUTH"}) {
			t.Errorf("another organisation's change is listed: %s", e.Envelope.Summary())
		}
	}
	// Newest first: the role withdrawn, the person removed, the
	// administrator named, the invitation withdrawn, then three joins, each
	// redeemed after it was created.
	want := []string{
		model.KindMemberRevoke, model.KindMemberRevoke, model.KindAffiliationAdmin,
		model.KindInviteRevoke, model.KindInviteCreate,
		model.KindInviteRedeem, model.KindInviteCreate,
		model.KindInviteRedeem, model.KindInviteCreate,
		model.KindInviteRedeem, model.KindInviteCreate,
	}
	if !slices.Equal(kinds, want) {
		t.Errorf("ORG-NORTH's membership history is\n%v\nwant\n%v", kinds, want)
	}

	// An invitation's transactions relate to it too.
	byInvite, err := h.reg.Log(operator, register.LogFilter{RefType: model.RefRelates, Target: "invite:" + withdrawn.ID})
	if err != nil || len(byInvite) != 2 {
		t.Errorf("the withdrawn invitation's transactions: %d %v", len(byInvite), err)
	}
}
