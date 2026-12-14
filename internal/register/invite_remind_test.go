// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE.

package register_test

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/Privasys/container-app-register/internal/model"
	"github.com/Privasys/container-app-register/internal/register"
)

// fakeSender stands in for the mailer: it keeps what it was asked to
// send, and refuses while down is set.
type fakeSender struct {
	sent []register.InviteReminder
	down error
}

func (f *fakeSender) send(due register.InviteReminder) error {
	if f.down != nil {
		return f.down
	}
	f.sent = append(f.sent, due)
	return nil
}

func reminders(t *testing.T, h *harness, id string) []*model.Transaction {
	t.Helper()
	got, err := h.reg.Log(h.principal("operator-1", "operator"), register.LogFilter{
		Kind: model.KindInviteRemind, RefType: model.RefRelates, Target: "invite:" + id,
	})
	if err != nil {
		t.Fatal(err)
	}
	return got
}

// An open invitation a week old is reminded by the hourly pass, and the
// invitation then says when.
func TestTheHourlyReminderShowsOnTheInvitation(t *testing.T) {
	h := newHarness(t)
	h.tick()
	operator := h.principal("operator-1", "operator")
	inv, _, err := h.reg.CreateEmailedInvite(operator, "registrar", 14*24*time.Hour,
		register.InviteRecipient{Email: "late@example.invalid"})
	if err != nil {
		t.Fatal(err)
	}
	if got := listedIDs(t, h, "operator-1", "operator")[inv.ID]; got == nil || got.RemindedAt != 0 {
		t.Fatalf("before any reminder: %+v", got)
	}
	h.now = h.now.Add(8 * 24 * time.Hour)
	due, err := h.reg.InviteReminders()
	if err != nil || len(due) != 1 {
		t.Fatalf("reminders = %v %v", due, err)
	}
	if err := h.reg.MarkReminded(inv.ID); err != nil {
		t.Fatal(err)
	}
	if got := listedIDs(t, h, "operator-1", "operator")[inv.ID]; got == nil || got.RemindedAt != h.now.Unix() {
		t.Errorf("after the hourly pass: %+v, want reminded_at %d", got, h.now.Unix())
	}
}

// The issuing party reminds the person by hand: the reminder goes out,
// the invitation says when, a transaction names who, and a second within
// the day is refused.
func TestTheIssuingPartyRemindsByHandOnceADay(t *testing.T) {
	h := newHarness(t)
	h.tick()
	operator := h.principal("operator-1", "operator")
	inv, secret, err := h.reg.CreateEmailedInvite(operator, "registrar", 14*24*time.Hour,
		register.InviteRecipient{Email: "ana@example.invalid", Name: "Ana"})
	if err != nil {
		t.Fatal(err)
	}
	mailer := &fakeSender{}
	h.now = h.now.Add(2 * 24 * time.Hour)
	got, err := h.reg.RemindInvite(operator, inv.ID, mailer.send)
	if err != nil {
		t.Fatal(err)
	}
	if len(mailer.sent) != 1 || mailer.sent[0].To.Email != "ana@example.invalid" || mailer.sent[0].To.Secret != secret ||
		mailer.sent[0].Invite.ID != inv.ID {
		t.Fatalf("sent %+v", mailer.sent)
	}
	if got.ID != inv.ID || got.Status != "open" || got.RemindedAt != h.now.Unix() || got.To == nil || got.To.Email != "ana@example.invalid" {
		t.Errorf("answered %+v", got)
	}
	txns := reminders(t, h, inv.ID)
	if len(txns) != 1 || txns[0].Envelope.Author.Sub != "operator-1" || txns[0].Envelope.Author.Role != "operator" {
		t.Fatalf("invite.remind transactions: %+v", txns)
	}
	if strings.Contains(txns[0].Envelope.Message, "ana@example.invalid") {
		t.Error("the transaction names the person")
	}

	h.now = h.now.Add(time.Hour)
	_, err = h.reg.RemindInvite(operator, inv.ID, mailer.send)
	if !errors.Is(err, register.ErrRemindedRecently) || len(mailer.sent) != 1 {
		t.Fatalf("a second reminder the same day: %v, %d sent", err, len(mailer.sent))
	}
	// The hourly pass does not send its own after one by hand.
	h.now = h.now.Add(6 * 24 * time.Hour)
	if due, _ := h.reg.InviteReminders(); len(due) != 0 {
		t.Errorf("the hourly pass reminds again: %v", due)
	}
	// A day on, the party may remind again.
	if got, err := h.reg.RemindInvite(operator, inv.ID, mailer.send); err != nil || got.RemindedAt != h.now.Unix() {
		t.Fatalf("a reminder the next day: %+v %v", got, err)
	}
	if n := len(reminders(t, h, inv.ID)); n != 2 || len(mailer.sent) != 2 {
		t.Errorf("%d transactions, %d sent; want 2 each", n, len(mailer.sent))
	}
}

// Another party, oversight included, may not remind the person of an
// invitation, and nobody may once it is finished or when it was a link.
func TestOnlyTheIssuingPartyRemindsAnOpenInvitation(t *testing.T) {
	h := newHarnessWith(t, t.TempDir(), carPackWithOverseers(t))
	recordOrganisations(t, h, "ORG-A", "ORG-B")
	join(t, h, "operator-1", "sub-a1", register.InviteRequest{Role: "police", Organisation: "ORG-A"})
	join(t, h, "operator-1", "sub-b1", register.InviteRequest{Role: "police", Organisation: "ORG-B"})
	issuer := h.principal("sub-a1", "police")
	emailed := func(email string) (*register.Invite, string) {
		t.Helper()
		h.tick()
		inv, secret, err := h.reg.Invite(issuer, register.InviteRequest{Organisation: "ORG-A",
			To: &register.InviteRecipient{Email: email}})
		if err != nil {
			t.Fatal(err)
		}
		return inv, secret
	}
	mailer := &fakeSender{}

	open, _ := emailed("open@example.invalid")
	h.tick()
	_, err := h.reg.RemindInvite(h.principal("sub-b1", "police"), open.ID, mailer.send)
	refusedAsAnotherParty(t, "the other firm reminding", err)
	_, err = h.reg.RemindInvite(h.principal("overseer-1", "overseer"), open.ID, mailer.send)
	refusedAsAnotherParty(t, "oversight reminding", err)

	used, secret := emailed("used@example.invalid")
	h.tick()
	if _, _, err := h.reg.RedeemInvite(issuer.Tenant, "sub-used", used.ID, secret); err != nil {
		t.Fatal(err)
	}
	withdrawn, _ := emailed("withdrawn@example.invalid")
	h.tick()
	if _, err := h.reg.RevokeInvite(issuer, withdrawn.ID, ""); err != nil {
		t.Fatal(err)
	}
	h.tick()
	link, _, err := h.reg.Invite(issuer, register.InviteRequest{Organisation: "ORG-A"})
	if err != nil {
		t.Fatal(err)
	}
	for name, id := range map[string]string{"used": used.ID, "withdrawn": withdrawn.ID, "a link": link.ID} {
		h.tick()
		if _, err := h.reg.RemindInvite(issuer, id, mailer.send); err == nil {
			t.Errorf("%s: reminded", name)
		}
	}

	h.now = h.now.Add(31 * 24 * time.Hour)
	if _, err := h.reg.RemindInvite(issuer, open.ID, mailer.send); err == nil || !strings.Contains(err.Error(), "expired") {
		t.Errorf("expired: %v", err)
	}
	if len(mailer.sent) != 0 {
		t.Errorf("sent %d reminders", len(mailer.sent))
	}
	if _, err := h.reg.RemindInvite(issuer, "no-such-id", mailer.send); err == nil || !strings.Contains(err.Error(), "no such") {
		t.Errorf("unknown: %v", err)
	}
}

// With the mailer down the reminder fails with its error, and nothing
// moves: the party may try again at once.
// A reminder by hand and the hourly pass never both write to the person:
// whichever is sending holds the invitation, and the other skips it or is
// refused; and the pass skips one reminded by hand since it listed it.
func TestTheHourlyPassAndAReminderByHandWriteOnce(t *testing.T) {
	h := newHarness(t)
	h.tick()
	operator := h.principal("operator-1", "operator")
	inv, _, err := h.reg.CreateEmailedInvite(operator, "registrar", 14*24*time.Hour,
		register.InviteRecipient{Email: "ana@example.invalid"})
	if err != nil {
		t.Fatal(err)
	}
	h.now = h.now.Add(8 * 24 * time.Hour)
	noWarn := func(id string, err error) { t.Errorf("warned about %s: %v", id, err) }

	// The pass runs while a reminder by hand is going out.
	var passSent int
	byHand := func(register.InviteReminder) error {
		n, err := h.reg.RemindDue(func(register.InviteReminder) error { return nil }, noWarn)
		passSent = n
		return err
	}
	if _, err := h.reg.RemindInvite(operator, inv.ID, byHand); err != nil {
		t.Fatal(err)
	}
	if passSent != 0 {
		t.Errorf("the pass sent %d while a reminder by hand was going out", passSent)
	}

	// A reminder by hand is asked for while the pass is sending.
	inv2, _, err := h.reg.CreateEmailedInvite(operator, "registrar", 14*24*time.Hour,
		register.InviteRecipient{Email: "rhys@example.invalid"})
	if err != nil {
		t.Fatal(err)
	}
	h.now = h.now.Add(8 * 24 * time.Hour)
	var handErr error
	sent, err := h.reg.RemindDue(func(d register.InviteReminder) error {
		_, handErr = h.reg.RemindInvite(operator, d.Invite.ID, func(register.InviteReminder) error {
			t.Error("a reminder by hand went out while the pass was sending")
			return nil
		})
		return nil
	}, noWarn)
	if err != nil || sent != 1 || !errors.Is(handErr, register.ErrRemindedRecently) {
		t.Fatalf("pass sent %d (%v); by hand: %v", sent, err, handErr)
	}
	if n := len(reminders(t, h, inv2.ID)); n != 1 {
		t.Errorf("%d invite.remind transactions, want 1", n)
	}

	// Within a day of the pass's reminder, one by hand is refused.
	h.now = h.now.Add(time.Hour)
	if _, err := h.reg.RemindInvite(operator, inv2.ID, (&fakeSender{}).send); !errors.Is(err, register.ErrRemindedRecently) {
		t.Errorf("a reminder by hand an hour after the pass's: %v", err)
	}
}

// The pass skips an invitation reminded by hand after it listed it.
func TestThePassSkipsOneRemindedByHandSinceItListed(t *testing.T) {
	h := newHarness(t)
	h.tick()
	operator := h.principal("operator-1", "operator")
	var ids []string
	for _, email := range []string{"ana@example.invalid", "rhys@example.invalid"} {
		inv, _, err := h.reg.CreateEmailedInvite(operator, "registrar", 14*24*time.Hour, register.InviteRecipient{Email: email})
		if err != nil {
			t.Fatal(err)
		}
		ids = append(ids, inv.ID)
	}
	h.now = h.now.Add(8 * 24 * time.Hour)
	byPass := map[string]int{}
	sent, err := h.reg.RemindDue(func(d register.InviteReminder) error {
		byPass[d.Invite.ID]++
		if len(byPass) == 1 {
			other := ids[0]
			if other == d.Invite.ID {
				other = ids[1]
			}
			if _, err := h.reg.RemindInvite(operator, other, (&fakeSender{}).send); err != nil {
				t.Errorf("by hand while the pass ran: %v", err)
			}
		}
		return nil
	}, func(id string, err error) { t.Errorf("warned about %s: %v", id, err) })
	if err != nil || sent != 1 || len(byPass) != 1 {
		t.Errorf("the pass sent %d: %v (%v)", sent, byPass, err)
	}
}

// A reminder that went out is recorded even if the invitation was
// accepted while it was being sent: it was written, and the day's limit
// counts from it.
func TestAReminderThatWentOutIsRecorded(t *testing.T) {
	h := newHarness(t)
	h.tick()
	operator := h.principal("operator-1", "operator")
	inv, secret, err := h.reg.CreateEmailedInvite(operator, "registrar", 14*24*time.Hour,
		register.InviteRecipient{Email: "ana@example.invalid"})
	if err != nil {
		t.Fatal(err)
	}
	h.tick()
	got, err := h.reg.RemindInvite(operator, inv.ID, func(register.InviteReminder) error {
		_, _, err := h.reg.RedeemInvite("gov", "sub-ana", inv.ID, secret)
		return err
	})
	if err != nil {
		t.Fatalf("a reminder sent as the invitation was accepted: %v", err)
	}
	if got.Status != "used" || got.RemindedAt != h.now.Unix() {
		t.Errorf("answered %+v", got)
	}
	if n := len(reminders(t, h, inv.ID)); n != 1 {
		t.Errorf("%d invite.remind transactions, want 1", n)
	}
}

func TestAReminderTheMailerRefusedIsNotRecorded(t *testing.T) {
	h := newHarness(t)
	h.tick()
	operator := h.principal("operator-1", "operator")
	inv, _, err := h.reg.CreateEmailedInvite(operator, "registrar", 14*24*time.Hour,
		register.InviteRecipient{Email: "ana@example.invalid"})
	if err != nil {
		t.Fatal(err)
	}
	mailer := &fakeSender{down: errors.New("mail: sender answered 503")}
	h.tick()
	_, err = h.reg.RemindInvite(operator, inv.ID, mailer.send)
	var notSent *register.ReminderNotSent
	if !errors.As(err, &notSent) || !strings.Contains(err.Error(), "sender answered 503") {
		t.Fatalf("with the mailer down: %v", err)
	}
	if got := listedIDs(t, h, "operator-1", "operator")[inv.ID]; got.RemindedAt != 0 {
		t.Errorf("reminded_at moved to %d", got.RemindedAt)
	}
	if n := len(reminders(t, h, inv.ID)); n != 0 {
		t.Errorf("%d invite.remind transactions", n)
	}
	mailer.down = nil
	h.tick()
	if _, err := h.reg.RemindInvite(operator, inv.ID, mailer.send); err != nil {
		t.Errorf("once the mailer is back: %v", err)
	}
}
