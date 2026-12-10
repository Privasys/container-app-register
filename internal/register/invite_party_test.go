// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE.

package register_test

import (
	"strings"
	"testing"

	"github.com/Privasys/container-app-register/internal/register"
)

func listedIDs(t *testing.T, h *harness, sub, role string) map[string]*register.Invite {
	t.Helper()
	got, err := h.reg.Invites(h.principal(sub, role))
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]*register.Invite{}
	for _, inv := range got {
		out[inv.ID] = inv
	}
	return out
}

func refusedAsAnotherParty(t *testing.T, what string, err error) {
	t.Helper()
	if err == nil || !strings.Contains(err.Error(), "another party issued it") {
		t.Errorf("%s: want the other-party refusal, got %v", what, err)
	}
}

// Two firms hold one role: each is its own party, and neither lists,
// reads the recipient of, or withdraws the other's invitations.
func TestTwoFirmsOnOneRoleAreTwoParties(t *testing.T) {
	h := newHarnessWith(t, t.TempDir(), carPackWithOverseers(t))
	recordOrganisations(t, h, "ORG-A", "ORG-B")
	join(t, h, "operator-1", "sub-a1", register.InviteRequest{Role: "police", Organisation: "ORG-A"})
	join(t, h, "sub-a1", "sub-a2", register.InviteRequest{Organisation: "ORG-A"})
	join(t, h, "operator-1", "sub-b1", register.InviteRequest{Role: "police", Organisation: "ORG-B"})

	h.tick()
	inv, _, err := h.reg.Invite(h.principal("sub-a1", "police"), register.InviteRequest{Organisation: "ORG-A",
		To: &register.InviteRecipient{Email: "next@example.invalid", Name: "Next Officer"}})
	if err != nil {
		t.Fatal(err)
	}

	// The other firm, acting in the same role, sees nothing of it.
	if got := listedIDs(t, h, "sub-b1", "police"); got[inv.ID] != nil {
		t.Errorf("the other firm lists the invitation: %+v", got[inv.ID])
	}
	h.tick()
	_, err = h.reg.RevokeInvite(h.principal("sub-b1", "police"), inv.ID, "")
	refusedAsAnotherParty(t, "the other firm withdrawing", err)

	// A colleague of the same firm, not an administrator, lists it with
	// its recipient, and may withdraw it.
	mine := listedIDs(t, h, "sub-a2", "police")[inv.ID]
	if mine == nil || mine.To == nil || mine.To.Email != "next@example.invalid" {
		t.Fatalf("a colleague lists %+v", mine)
	}
	// Oversight still reads it; its names stay behind the clearance.
	if o := listedIDs(t, h, "overseer-1", "overseer")[inv.ID]; o == nil || o.To != nil {
		t.Errorf("uncleared oversight lists %+v", o)
	}
	h.tick()
	if _, err := h.reg.RevokeInvite(h.principal("sub-a2", "police"), inv.ID, ""); err != nil {
		t.Errorf("a colleague withdrawing: %v", err)
	}
}

// An issuer who holds the role in no organisation keeps the rule by role:
// another holder of the role lists and withdraws the invitation.
func TestAnIssuerWithNoFirmKeepsTheRuleByRole(t *testing.T) {
	h := newHarnessWith(t, t.TempDir(), carPackWithOverseers(t))
	h.tick()
	inv, _, err := h.reg.CreateInvite(h.principal("operator-1", "operator"), "insurer", "", 0)
	if err != nil {
		t.Fatal(err)
	}
	if got := listedIDs(t, h, "operator-2", "operator"); got[inv.ID] == nil {
		t.Error("another operator does not list it")
	}
	h.tick()
	if _, err := h.reg.RevokeInvite(h.principal("operator-2", "operator"), inv.ID, ""); err != nil {
		t.Errorf("another operator withdrawing: %v", err)
	}
}

// An issuer who has left the firm through which they held a role held only
// through organisations is a party of one: their former colleagues and
// everyone else acting in the role lose the invitation, and they keep it.
func TestAnIssuerWhoLeftTheirFirmIsAPartyOfOne(t *testing.T) {
	h := newHarnessWith(t, t.TempDir(), carPackWithOverseers(t))
	recordOrganisations(t, h, "ORG-A", "ORG-B")
	join(t, h, "operator-1", "sub-a1", register.InviteRequest{Role: "police", Organisation: "ORG-A"})
	join(t, h, "sub-a1", "sub-a2", register.InviteRequest{Organisation: "ORG-A"})
	join(t, h, "operator-1", "sub-b1", register.InviteRequest{Role: "police", Organisation: "ORG-B"})
	h.tick()
	if _, err := h.reg.SetOrganisationAdmin(h.principal("sub-a1", "police"), "ORG-A", "sub-a2", true, ""); err != nil {
		t.Fatal(err)
	}
	h.tick()
	inv, _, err := h.reg.Invite(h.principal("sub-a2", "police"), register.InviteRequest{Organisation: "ORG-A"})
	if err != nil {
		t.Fatal(err)
	}
	h.tick()
	if _, err := h.reg.RemoveFromOrganisation(h.principal("sub-a1", "police"), "ORG-A", "sub-a2", "Left."); err != nil {
		t.Fatal(err)
	}
	if got := listedIDs(t, h, "sub-b1", "police"); got[inv.ID] != nil {
		t.Error("another firm lists the invitation of someone who left their firm")
	}
	_, err = h.reg.RevokeInvite(h.principal("sub-b1", "police"), inv.ID, "")
	refusedAsAnotherParty(t, "another firm withdrawing", err)
	if got := listedIDs(t, h, "sub-a1", "police"); got[inv.ID] != nil {
		t.Error("a former colleague lists the invitation of someone who left the firm")
	}
	if got := listedIDs(t, h, "sub-a2", "police"); got[inv.ID] == nil {
		t.Error("the issuer no longer lists their own invitation")
	}
	if got := listedIDs(t, h, "overseer-1", "overseer"); got[inv.ID] == nil {
		t.Error("oversight does not list it")
	}
}
