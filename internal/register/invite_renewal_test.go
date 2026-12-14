// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE.

package register_test

import (
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Privasys/container-app-register/internal/model"
	"github.com/Privasys/container-app-register/internal/register"
)

func renewalHarness(t *testing.T) *harness {
	t.Helper()
	h := newHarnessWith(t, t.TempDir(), carPackWithOverseers(t))
	recordOrganisations(t, h, "ORG-A", "ORG-B")
	join(t, h, "operator-1", "sub-a1", register.InviteRequest{Role: "police", Organisation: "ORG-A"})
	join(t, h, "operator-1", "sub-b1", register.InviteRequest{Role: "police", Organisation: "ORG-B"})
	return h
}

// Renewing an expired invitation gives a new one that names it, the old one
// names its renewal, and the renewal's transaction relates to the old one.
// The same invitation is not renewed twice.
func TestRenewingAnExpiredInvitationLinksBoth(t *testing.T) {
	h := renewalHarness(t)
	admin := h.principal("sub-a1", "police")
	h.tick()
	old, _, err := h.reg.Invite(admin, register.InviteRequest{Organisation: "ORG-A", ValidFor: 24 * time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	h.now = h.now.Add(48 * time.Hour)

	renewal, _, err := h.reg.Invite(admin, register.InviteRequest{Organisation: "ORG-A", Renews: old.ID})
	if err != nil {
		t.Fatal(err)
	}
	if renewal.Renews != old.ID || renewal.Status != "open" {
		t.Errorf("the renewal is %+v", renewal)
	}
	listed := listedIDs(t, h, "sub-a1", "police")
	if got := listed[old.ID]; got == nil || got.Status != "expired" || got.RenewedBy != renewal.ID || got.RevokedAt != 0 {
		t.Errorf("the old invitation lists as %+v", got)
	}
	if got := listed[renewal.ID]; got == nil || got.Renews != old.ID {
		t.Errorf("the renewal lists as %+v", got)
	}

	entries, err := h.reg.Log(h.principal("operator-1", "operator"),
		register.LogFilter{RefType: model.RefRelates, Target: "invite:" + old.ID, Limit: 100})
	if err != nil {
		t.Fatal(err)
	}
	related := false
	for _, e := range entries {
		if e.Envelope.Kind == model.KindInviteCreate &&
			slices.Contains(e.Envelope.Refs, model.Ref{Type: model.RefRelates, Target: "invite:" + renewal.ID}) {
			related = true
		}
	}
	if !related {
		t.Error("the renewal's transaction does not relate to the old invitation")
	}

	h.tick()
	_, _, err = h.reg.Invite(admin, register.InviteRequest{Organisation: "ORG-A", Renews: old.ID})
	if err == nil || !strings.Contains(err.Error(), "already renewed") {
		t.Errorf("renewing twice: %v", err)
	}
}

// Renewing an open invitation withdraws it, in the same transaction.
func TestRenewingAnOpenInvitationWithdrawsIt(t *testing.T) {
	h := renewalHarness(t)
	admin := h.principal("sub-a1", "police")
	h.tick()
	old, _, err := h.reg.Invite(admin, register.InviteRequest{Organisation: "ORG-A",
		To: &register.InviteRecipient{Email: "next@example.invalid"}})
	if err != nil {
		t.Fatal(err)
	}
	h.tick()
	at := h.now.Unix()
	renewal, _, err := h.reg.Invite(admin, register.InviteRequest{Organisation: "ORG-A", Renews: old.ID,
		To: &register.InviteRecipient{Email: "Next@Example.invalid "}})
	if err != nil {
		t.Fatal(err)
	}
	got := listedIDs(t, h, "sub-a1", "police")[old.ID]
	if got == nil || got.Status != "revoked" || got.RevokedAt != at || got.RevokedBy != "sub-a1" ||
		got.RenewedBy != renewal.ID || !strings.Contains(got.RevokedReason, renewal.ID) || got.To != nil {
		t.Errorf("the old invitation lists as %+v", got)
	}
}

// Only the party that issued an invitation renews it, and only for the same
// organisation and role.
func TestARenewalIsTheIssuingPartysAndLikeForLike(t *testing.T) {
	h := renewalHarness(t)
	operator := h.principal("operator-1", "operator")
	h.tick()
	theirs, _, err := h.reg.Invite(h.principal("sub-a1", "police"), register.InviteRequest{Organisation: "ORG-A"})
	if err != nil {
		t.Fatal(err)
	}
	h.tick()
	_, _, err = h.reg.Invite(h.principal("sub-b1", "police"), register.InviteRequest{Organisation: "ORG-B", Renews: theirs.ID})
	refusedAsAnotherParty(t, "another firm renewing", err)

	h.tick()
	old, _, err := h.reg.Invite(operator, register.InviteRequest{Role: "police", Organisation: "ORG-A"})
	if err != nil {
		t.Fatal(err)
	}
	for name, req := range map[string]register.InviteRequest{
		"organisation": {Role: "police", Organisation: "ORG-B", Renews: old.ID},
		"role":         {Role: "insurer", Organisation: "ORG-A", Renews: old.ID},
	} {
		h.tick()
		if _, _, err := h.reg.Invite(operator, req); err == nil || !strings.Contains(err.Error(), "a renewal is for the "+name) {
			t.Errorf("a renewal for another %s: %v", name, err)
		}
	}
	if got := listedIDs(t, h, "operator-1", "operator")[old.ID]; got == nil || got.Status != "open" || got.RenewedBy != "" {
		t.Errorf("a refused renewal left the old invitation as %+v", got)
	}

	h.tick()
	if _, _, err := h.reg.Invite(operator, register.InviteRequest{Renews: "0000000000000000", Role: "police"}); err == nil {
		t.Error("renewing an invitation that does not exist was accepted")
	}

	// A used invitation has nothing left to renew.
	h.tick()
	used, secret, err := h.reg.Invite(operator, register.InviteRequest{Role: "police", Organisation: "ORG-A"})
	if err != nil {
		t.Fatal(err)
	}
	h.tick()
	if _, _, err := h.reg.RedeemInvite("gov", "sub-a2", used.ID, secret); err != nil {
		t.Fatal(err)
	}
	h.tick()
	if _, _, err := h.reg.Invite(operator, register.InviteRequest{Role: "police", Organisation: "ORG-A", Renews: used.ID}); err == nil ||
		!strings.Contains(err.Error(), "was used") {
		t.Errorf("renewing a used invitation: %v", err)
	}
}

// A renewal is for the person the invitation was for: an emailed one by
// email to the same address, while the register still holds it; a link by
// a link. Once an expired invitation's address is destroyed it is not
// renewed, only issued afresh. No refusal says the address.
func TestARenewalIsForTheSamePerson(t *testing.T) {
	h := renewalHarness(t)
	admin := h.principal("sub-a1", "police")
	h.tick()
	emailed, _, err := h.reg.Invite(admin, register.InviteRequest{Organisation: "ORG-A", ValidFor: 24 * time.Hour,
		To: &register.InviteRecipient{Email: "ana@example.invalid"}})
	if err != nil {
		t.Fatal(err)
	}
	link, _, err := h.reg.Invite(admin, register.InviteRequest{Organisation: "ORG-A"})
	if err != nil {
		t.Fatal(err)
	}
	for name, req := range map[string]register.InviteRequest{
		"to a link":          {Organisation: "ORG-A", Renews: emailed.ID},
		"to another address": {Organisation: "ORG-A", Renews: emailed.ID, To: &register.InviteRecipient{Email: "rhys@example.invalid"}},
		"a link, by email":   {Organisation: "ORG-A", Renews: link.ID, To: &register.InviteRecipient{Email: "ana@example.invalid"}},
	} {
		h.tick()
		_, _, err := h.reg.Invite(admin, req)
		if err == nil {
			t.Errorf("a renewal %s was accepted", name)
		} else if strings.Contains(err.Error(), "ana@") {
			t.Errorf("a refusal says the address: %v", err)
		}
	}

	// Expired, and its address destroyed by the hourly pass: not renewed.
	h.now = h.now.Add(48 * time.Hour)
	if _, err := h.reg.ForgetExpiredRecipients(); err != nil {
		t.Fatal(err)
	}
	h.tick()
	if _, _, err := h.reg.Invite(admin, register.InviteRequest{Organisation: "ORG-A", Renews: emailed.ID,
		To: &register.InviteRecipient{Email: "ana@example.invalid"}}); err == nil || !strings.Contains(err.Error(), "issue a new invitation") {
		t.Errorf("renewing once the address is destroyed: %v", err)
	}
	// A link has no address to lose: it is renewed as a link.
	h.tick()
	if renewal, _, err := h.reg.Invite(admin, register.InviteRequest{Organisation: "ORG-A", Renews: link.ID}); err != nil || renewal.Renews != link.ID {
		t.Errorf("renewing a link as a link: %+v %v", renewal, err)
	}
}

// A renewal of an invitation to an appointment is to the same appointment.
func TestARenewalIsForTheSameAppointment(t *testing.T) {
	h := newHarnessWith(t, t.TempDir(), carPackWithAppointments(t, nil))
	manager, _ := setUpFleets(t, h)
	record(t, h, "appoint_driver", map[string]any{"ref": "DA-3", "fleet_number": "F-1"})
	h.tick()
	old, _, err := h.reg.Invite(manager, register.InviteRequest{Role: "designated_driver", Appointment: "DA-1"})
	if err != nil {
		t.Fatal(err)
	}
	h.tick()
	if _, _, err := h.reg.Invite(manager, register.InviteRequest{Role: "designated_driver", Appointment: "DA-3", Renews: old.ID}); err == nil ||
		!strings.Contains(err.Error(), "a renewal is for the appointment") {
		t.Errorf("a renewal for another appointment: %v", err)
	}
	h.tick()
	if renewal, _, err := h.reg.Invite(manager, register.InviteRequest{Role: "designated_driver", Appointment: "DA-1", Renews: old.ID}); err != nil || renewal.Renews != old.ID {
		t.Errorf("a renewal for the same appointment: %+v %v", renewal, err)
	}
}
