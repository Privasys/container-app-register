// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE.

package register_test

import (
	"encoding/json"
	"slices"
	"strings"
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
	if _, err := h.reg.SetOrganisationAdmin(admin, "ORG-NORTH", "sub-north-2", true, ""); err != nil {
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

// An organisation whose key is too long for the log's ref index still has
// its membership changed: the changes carry no organisation ref, and keep
// the invitation's.
func TestALongOrganisationKeyDoesNotStopItsMembership(t *testing.T) {
	h := newHarnessWith(t, t.TempDir(), carPackWithLongKeys(t))
	long := "ORG-" + strings.Repeat("L", 150)
	recordOrganisations(t, h, long)
	operator := h.principal("operator-1", "operator")

	h.tick()
	inv, secret, err := h.reg.Invite(operator, register.InviteRequest{Role: "police", Organisation: long})
	if err != nil {
		t.Fatalf("an invitation into it: %v", err)
	}
	h.tick()
	_, txn, err := h.reg.RedeemInvite("gov", "sub-long-1", inv.ID, secret)
	if err != nil {
		t.Fatalf("joining it: %v", err)
	}
	want := []model.Ref{{Type: model.RefRelates, Target: "invite:" + inv.ID}}
	if !slices.Equal(txn.Envelope.Refs, want) {
		t.Errorf("joining relates to %v", txn.Envelope.Refs)
	}
	join(t, h, "sub-long-1", "sub-long-2", register.InviteRequest{Organisation: long})
	h.tick()
	if _, err := h.reg.SetOrganisationAdmin(h.principal("sub-long-1", "police"), long, "sub-long-2", true, ""); err != nil {
		t.Errorf("naming an administrator: %v", err)
	}
	h.tick()
	if _, err := h.reg.RemoveFromOrganisation(h.principal("sub-long-1", "police"), long, "sub-long-2", "Left."); err != nil {
		t.Errorf("removing a person: %v", err)
	}
	h.tick()
	if _, err := h.reg.WithdrawOrganisationRole(operator, long, "police", "Disbanded."); err != nil {
		t.Errorf("withdrawing a role: %v", err)
	}
}

// The organisations pack with organisation references and names of any
// length.
func carPackWithLongKeys(t *testing.T) []byte {
	t.Helper()
	var doc map[string]any
	if err := json.Unmarshal(carPackWithOrganisations(t), &doc); err != nil {
		t.Fatal(err)
	}
	orgs := doc["organisations"].(map[string]any)["class"]
	for _, c := range doc["classes"].([]any) {
		class := c.(map[string]any)
		if class["name"] != orgs {
			continue
		}
		props := class["schema"].(map[string]any)["properties"].(map[string]any)
		for _, name := range []string{"reference", "name"} {
			delete(props[name].(map[string]any), "pattern")
			delete(props[name].(map[string]any), "maxLength")
		}
	}
	out, _ := json.Marshal(doc)
	return out
}
