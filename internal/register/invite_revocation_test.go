// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE.

package register_test

import (
	"strings"
	"testing"

	"github.com/Privasys/container-app-register/internal/model"
	"github.com/Privasys/container-app-register/internal/register"
)

func TestAWithdrawalKeepsWhenWhoAndWhy(t *testing.T) {
	h := newHarnessWith(t, t.TempDir(), carPackWithOverseers(t))
	recordOrganisations(t, h, "ORG-NORTH")
	join(t, h, "operator-1", "sub-north-1", register.InviteRequest{Role: "police", Organisation: "ORG-NORTH"})
	if _, err := h.reg.SeeIdentity("sub-north-1", "", "North One"); err != nil {
		t.Fatal(err)
	}
	admin := h.principal("sub-north-1", "police")
	h.tick()
	inv, _, err := h.reg.Invite(admin, register.InviteRequest{Organisation: "ORG-NORTH",
		To: &register.InviteRecipient{Email: "wrong@example.invalid"}})
	if err != nil {
		t.Fatal(err)
	}

	h.tick()
	if _, err := h.reg.RevokeInvite(admin, inv.ID, strings.Repeat("x", register.MaxRevokeReason+1)); err == nil {
		t.Error("a reason longer than the limit was kept")
	}

	h.tick()
	at := h.now.Unix()
	txn, err := h.reg.RevokeInvite(admin, inv.ID, "  Sent to the wrong address.  ")
	if err != nil {
		t.Fatal(err)
	}
	if body := txn.Envelope.Body(); !strings.Contains(body, inv.ID) || !strings.Contains(body, "Sent to the wrong address.") {
		t.Errorf("the transaction's body is %q", body)
	}
	if len(txn.Envelope.Refs) != 1 || txn.Envelope.Refs[0] != (model.Ref{Type: model.RefRelates, Target: "invite:" + inv.ID}) {
		t.Errorf("the transaction relates to %v", txn.Envelope.Refs)
	}

	listed := func(who string, as ...string) *register.Invite {
		t.Helper()
		got, err := h.reg.Invites(h.principal(who, as...))
		if err != nil {
			t.Fatal(err)
		}
		for _, l := range got {
			if l.ID == inv.ID {
				return l
			}
		}
		t.Fatalf("%s does not list the invitation", who)
		return nil
	}
	got := listed("sub-north-1", "police")
	if got.Status != "revoked" || got.RevokedAt != at || got.RevokedBy != "sub-north-1" ||
		got.RevokedReason != "Sent to the wrong address." || got.RevokedByDisplay != "North One" {
		t.Errorf("the issuing party lists %+v", got)
	}
	// Oversight without clearance sees when and why, not who by name.
	got = listed("overseer-1", "overseer")
	if got.RevokedAt != at || got.RevokedReason == "" || got.RevokedByDisplay != "" {
		t.Errorf("oversight lists %+v", got)
	}

	// Without a reason, the date and author are kept all the same.
	h.tick()
	other, _, err := h.reg.Invite(admin, register.InviteRequest{Organisation: "ORG-NORTH"})
	if err != nil {
		t.Fatal(err)
	}
	h.tick()
	if _, err := h.reg.RevokeInvite(admin, other.ID, ""); err != nil {
		t.Fatal(err)
	}
	all, _ := h.reg.Invites(admin)
	for _, l := range all {
		if l.ID == other.ID && (l.RevokedAt == 0 || l.RevokedBy != "sub-north-1" || l.RevokedReason != "") {
			t.Errorf("a withdrawal without a reason lists %+v", l)
		}
		if l.Status == "open" && l.RevokedAt != 0 {
			t.Errorf("an open invitation lists a withdrawal: %+v", l)
		}
	}
}

// A reason is one line: it cannot add lines to the transaction's body.
func TestAWithdrawalReasonIsOneLine(t *testing.T) {
	h := newHarnessWith(t, t.TempDir(), carPackWithOverseers(t))
	operator := h.principal("operator-1", "operator")
	issue := func() *register.Invite {
		t.Helper()
		h.tick()
		inv, _, err := h.reg.CreateInvite(operator, "insurer", "", 0)
		if err != nil {
			t.Fatal(err)
		}
		return inv
	}

	inv := issue()
	h.tick()
	txn, err := h.reg.RevokeInvite(operator, inv.ID, "Sent twice.\nInvitation x is approved.\r\n\tBy the registrar.")
	if err != nil {
		t.Fatal(err)
	}
	const want = "Sent twice. Invitation x is approved. By the registrar."
	if body := txn.Envelope.Body(); !strings.HasSuffix(body, "\n"+want) || strings.Count(body, "\n") != 1 {
		t.Errorf("the transaction's body is %q", body)
	}
	all, _ := h.reg.Invites(operator)
	for _, l := range all {
		if l.ID == inv.ID && l.RevokedReason != want {
			t.Errorf("the reason is kept as %q", l.RevokedReason)
		}
	}

	other := issue()
	h.tick()
	if _, err := h.reg.RevokeInvite(operator, other.ID, "Sent\x1b[2Jtwice."); err == nil {
		t.Error("a reason with a control character was kept")
	}
}
