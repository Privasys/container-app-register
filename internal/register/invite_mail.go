// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE.

package register

import (
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/Privasys/container-app-register/internal/auth"
	"github.com/Privasys/container-app-register/internal/byok"
	"github.com/Privasys/container-app-register/internal/model"
	"github.com/Privasys/container-app-register/internal/store"
)

// RemindAfter is how long an invitation waits unanswered before the
// person is reminded of it.
const RemindAfter = 7 * 24 * time.Hour

// InviteRecipient is who an emailed invitation is for. Everything the
// register persists is a ledger entry, so this is sealed under a key of
// the invitation's own, together with the link's secret the reminder has
// to repeat. The key is destroyed as soon as the invitation is accepted,
// withdrawn or expired, and nothing of the address remains.
type InviteRecipient struct {
	Email        string `json:"email"`
	Name         string `json:"name,omitempty"`
	Organisation string `json:"organisation,omitempty"`
	Secret       string `json:"secret,omitempty"`
}

// InviteReminder is an invitation due its reminder.
type InviteReminder struct {
	Invite *Invite
	To     InviteRecipient
}

func inviteScope(tenant, id string) string { return tenant + "/invite/" + id }

// sealRecipient returns the writes that hold a recipient under a new key.
func (r *Register) sealRecipient(tx *store.Tx, tenant, id string, at int64, to InviteRecipient) ([]model.WriteOp, error) {
	scope := inviteScope(tenant, id)
	dek, ops, err := r.ensureDEK(tx, newWriteCtx(tenant, at), scope, "invite", id)
	if err != nil {
		return nil, err
	}
	plain, err := json.Marshal(to)
	if err != nil {
		return nil, err
	}
	ct, err := byok.Encrypt(dek, scope, id, 0, plain)
	if err != nil {
		return nil, err
	}
	sealed, err := json.Marshal(ct)
	if err != nil {
		return nil, err
	}
	return append(ops, model.WriteOp{
		Table: "invite_recipients",
		Key:   map[string]any{"id": id},
		Values: map[string]any{
			"tenant": tenant, "scope": scope, "sealed": model.Binary(sealed), "reminded_at": int64(0),
		},
	}), nil
}

// forgetRecipient returns the writes that destroy an invitation's
// recipient, and the scope to forget once they commit; nothing for an
// invitation that was issued as a bare link, or already forgotten.
func (r *Register) forgetRecipient(tx *store.Tx, id string, at int64) ([]model.WriteOp, string, error) {
	row, err := tx.QueryOne("SELECT scope FROM `invite_recipients` WHERE id = " + store.Lit(id))
	if err != nil || row == nil {
		return nil, "", err
	}
	scope := row.Str("scope")
	key, err := tx.QueryOne("SELECT destroyed_at FROM `dek_keys` WHERE scope = " + store.Lit(scope))
	if err != nil {
		return nil, "", err
	}
	if key == nil || key.Int("destroyed_at") != 0 {
		return nil, "", nil
	}
	return []model.WriteOp{
		{
			Table: "dek_keys",
			Key:   map[string]any{"scope": scope},
			Values: map[string]any{
				"op_wrap": model.Binary(nil), "rec_wrap": model.Binary(nil), "destroyed_at": at,
			},
		},
		{
			Table:  "invite_recipients",
			Key:    map[string]any{"id": id},
			Values: map[string]any{"sealed": model.Binary(nil)},
		},
	}, scope, nil
}

// openRecipient reads a sealed recipient row.
func (r *Register) openRecipient(tx *store.Tx, row store.Row) (InviteRecipient, bool, error) {
	var to InviteRecipient
	key, err := tx.QueryOne("SELECT op_wrap, destroyed_at FROM `dek_keys` WHERE scope = " + store.Lit(row.Str("scope")))
	if err != nil {
		return to, false, err
	}
	if key == nil || key.Int("destroyed_at") != 0 {
		return to, false, nil
	}
	var ct byok.Ciphertext
	if err := json.Unmarshal(row.Bytes("sealed"), &ct); err != nil {
		return to, false, fmt.Errorf("register: invitation: %w", err)
	}
	dek, err := r.ring.UnwrapOperational(ct.Scope, key.Bytes("op_wrap"))
	if err != nil {
		return to, false, err
	}
	plain, err := byok.Decrypt(dek, &ct, row.Str("id"), 0)
	if err != nil {
		return to, false, err
	}
	if err := json.Unmarshal(plain, &to); err != nil {
		return to, false, fmt.Errorf("register: invitation: %w", err)
	}
	return to, true, nil
}

// inviteeOf marks an emailed invitation, and while it is open shows who
// it is for.
func (r *Register) inviteeOf(tx *store.Tx, inv *Invite) error {
	row, err := tx.QueryOne("SELECT * FROM `invite_recipients` WHERE id = " + store.Lit(inv.ID))
	if err != nil || row == nil {
		return err
	}
	inv.Emailed = true
	inv.RemindedAt = row.Int("reminded_at")
	if inv.Status != "open" {
		return nil
	}
	to, readable, err := r.openRecipient(tx, row)
	if err != nil || !readable {
		return err
	}
	inv.To = &InviteeShown{Name: to.Name, Email: to.Email, Organisation: to.Organisation}
	return nil
}

// InviteReminders lists the open invitations due a reminder.
func (r *Register) InviteReminders() ([]InviteReminder, error) {
	var out []InviteReminder
	err := r.st.Do(func(tx *store.Tx) error {
		rows, err := tx.Query("SELECT * FROM `invite_recipients` WHERE reminded_at = 0")
		if err != nil {
			return err
		}
		for _, row := range rows {
			inviteRow, err := tx.QueryOne("SELECT * FROM `invites` WHERE id = " + store.Lit(row.Str("id")))
			if err != nil {
				return err
			}
			if inviteRow == nil {
				continue
			}
			inv := r.decodeInvite(inviteRow)
			if inv.Status != "open" || r.now() < inv.CreatedAt+int64(RemindAfter.Seconds()) {
				continue
			}
			to, readable, err := r.openRecipient(tx, row)
			if err != nil {
				return err
			}
			if readable {
				out = append(out, InviteReminder{Invite: inv, To: to})
			}
		}
		return nil
	})
	return out, err
}

// claimReminder holds an invitation while one reminder of it is being
// sent, by hand or by the hourly pass; false when one already is.
func (r *Register) claimReminder(id string) bool {
	_, busy := r.reminding.LoadOrStore(id, struct{}{})
	return !busy
}

// RemindDue sends the hourly reminders. Each invitation InviteReminders
// lists is claimed as a reminder by hand claims it, and checked again
// just before it goes out: one reminded by hand meanwhile, answered or
// withdrawn is skipped. send writes a reminder; what it refuses is
// passed to warn and not recorded. It says how many went out.
func (r *Register) RemindDue(send func(InviteReminder) error, warn func(id string, err error)) (int, error) {
	due, err := r.InviteReminders()
	if err != nil {
		return 0, err
	}
	sent := 0
	for _, d := range due {
		id := d.Invite.ID
		if !r.claimReminder(id) {
			continue
		}
		func() {
			defer r.reminding.Delete(id)
			still := false
			if err := r.st.Do(func(tx *store.Tx) error {
				var err error
				still, err = r.stillDue(tx, id)
				return err
			}); err != nil {
				warn(id, err)
				return
			}
			if !still {
				return
			}
			if err := send(d); err != nil {
				warn(id, err)
				return
			}
			sent++
			if err := r.MarkReminded(id); err != nil {
				warn(id, err)
			}
		}()
	}
	return sent, nil
}

// stillDue says whether an invitation is still open and never reminded.
func (r *Register) stillDue(tx *store.Tx, id string) (bool, error) {
	row, err := tx.QueryOne("SELECT reminded_at FROM `invite_recipients` WHERE id = " + store.Lit(id))
	if err != nil || row == nil || row.Int("reminded_at") != 0 {
		return false, err
	}
	inviteRow, err := tx.QueryOne("SELECT * FROM `invites` WHERE id = " + store.Lit(id))
	if err != nil || inviteRow == nil {
		return false, err
	}
	return r.decodeInvite(inviteRow).Status == "open", nil
}

// MarkReminded records that a reminder went out, so it goes out once.
func (r *Register) MarkReminded(id string) error {
	return r.st.Do(func(tx *store.Tx) error {
		at := r.now()
		_, err := r.commit(tx, model.Envelope{
			Kind: model.KindInviteRemind, Tenant: r.opts.Tenant, Author: r.systemAuthor("Reminders"), Timestamp: at,
			Message: clip("Remind the person invited by invitation "+id, model.MaxSummary),
			Refs:    []model.Ref{inviteRef(id)},
		}, []model.WriteOp{{
			Table: "invite_recipients", Key: map[string]any{"id": id}, Values: map[string]any{"reminded_at": at},
		}})
		return err
	})
}

// ForgetExpiredRecipients destroys the recipient of every invitation
// that ran out unanswered, and says how many.
func (r *Register) ForgetExpiredRecipients() (int, error) {
	n := 0
	err := r.st.Do(func(tx *store.Tx) error {
		rows, err := tx.Query("SELECT id FROM `invite_recipients`")
		if err != nil {
			return err
		}
		for _, row := range rows {
			id := row.Str("id")
			inviteRow, err := tx.QueryOne("SELECT * FROM `invites` WHERE id = " + store.Lit(id))
			if err != nil {
				return err
			}
			if inviteRow == nil || r.decodeInvite(inviteRow).Status != "expired" {
				continue
			}
			at := r.now()
			ops, scope, err := r.forgetRecipient(tx, id, at)
			if err != nil {
				return err
			}
			if len(ops) == 0 {
				continue
			}
			if _, err := r.commit(tx, model.Envelope{
				Kind: model.KindInviteExpire, Tenant: r.opts.Tenant, Author: r.systemAuthor("Reminders"), Timestamp: at,
				Message: composeMessage(clip("Forget who invitation "+id+" was for", model.MaxSummary),
					"It expired unanswered. Key "+scope+" destroyed."),
			}, ops); err != nil {
				return err
			}
			r.ring.Forget(scope)
			n++
		}
		return nil
	})
	return n, err
}

// RemindEvery is how often the party that issued an emailed invitation
// may remind the person of it by hand.
const RemindEvery = 24 * time.Hour

// ErrRemindedRecently refuses a reminder by hand within RemindEvery of
// the last reminder, so the register cannot be used to write to someone
// over and over.
var ErrRemindedRecently = errors.New("reminded too recently")

// ReminderNotSent is the sender's refusal of a reminder by hand. Nothing
// is recorded when it is returned.
type ReminderNotSent struct{ Err error }

func (e *ReminderNotSent) Error() string { return "the reminder was not sent: " + e.Err.Error() }

func (e *ReminderNotSent) Unwrap() error { return e.Err }

// RemindInvite reminds the person of an emailed invitation now, by hand.
// Only the party that issued it may, while it is open and its recipient
// can be read, and at most once in RemindEvery, counting the hourly
// reminder too. send writes the reminder; the register holds no sender of
// its own. It is called outside the store's lock, and when it fails
// nothing is recorded. Otherwise an invite.remind transaction names the
// caller, even if the invitation was answered while the reminder went
// out, and the invitation is answered as Invites would show it. The
// hourly pass and this claim the invitation the same way, so the person
// is written to once.
func (r *Register) RemindInvite(p *auth.Principal, id string, send func(InviteReminder) error) (*Invite, error) {
	if !r.claimReminder(id) {
		return nil, fmt.Errorf("invitation %s is being reminded already: %w", id, ErrRemindedRecently)
	}
	defer r.reminding.Delete(id)

	var due InviteReminder
	if err := r.st.Do(func(tx *store.Tx) error {
		var err error
		due, err = r.dueByHand(tx, p, id)
		return err
	}); err != nil {
		return nil, err
	}
	if err := send(due); err != nil {
		return nil, &ReminderNotSent{Err: err}
	}

	names, err := r.profileNames()
	if err != nil {
		return nil, err
	}
	var shown *Invite
	err = r.st.Do(func(tx *store.Tx) error {
		// The reminder went out, so it is recorded whatever happened to
		// the invitation meanwhile: the day's limit counts from it.
		at := r.now()
		if _, err := r.commit(tx, model.Envelope{
			Kind: model.KindInviteRemind, Tenant: p.Tenant, Author: principalAuthor(p), Timestamp: at,
			Message: clip("Remind the person invited by invitation "+id, model.MaxSummary),
			Refs:    []model.Ref{inviteRef(id)},
		}, []model.WriteOp{{
			Table: "invite_recipients", Key: map[string]any{"id": id}, Values: map[string]any{"reminded_at": at},
		}}); err != nil {
			return err
		}
		row, err := tx.QueryOne("SELECT * FROM `invites` WHERE id = " + store.Lit(id))
		if err != nil {
			return err
		}
		shown, _, err = r.showInvite(tx, p, row, names)
		return err
	})
	if err != nil {
		return nil, err
	}
	return shown, nil
}

// dueByHand checks that the caller may remind the person of an invitation
// now, and opens who it is for.
func (r *Register) dueByHand(tx *store.Tx, p *auth.Principal, id string) (InviteReminder, error) {
	var due InviteReminder
	row, err := tx.QueryOne("SELECT * FROM `invites` WHERE id = " + store.Lit(id) +
		" AND tenant = " + store.Lit(p.Tenant))
	if err != nil {
		return due, err
	}
	if row == nil {
		return due, fmt.Errorf("no such invitation")
	}
	inv := r.decodeInvite(row)
	if err := r.inviteOrganisationOf(tx, inv); err != nil {
		return due, err
	}
	if ours, err := r.issuedByParty(tx, p, row, inv); err != nil {
		return due, err
	} else if !ours {
		return due, fmt.Errorf("%s may not remind anyone of this invitation: another party issued it", p.Acting)
	}
	if inv.Status != "open" {
		return due, fmt.Errorf("invitation %s is not awaiting anyone: it is %s", id, inv.Status)
	}
	recipient, err := tx.QueryOne("SELECT * FROM `invite_recipients` WHERE id = " + store.Lit(id))
	if err != nil {
		return due, err
	}
	if recipient == nil {
		return due, fmt.Errorf("invitation %s was issued as a link, not sent by email: there is nobody to remind", id)
	}
	if last := recipient.Int("reminded_at"); last != 0 && r.now() < last+int64(RemindEvery.Seconds()) {
		return due, fmt.Errorf("invitation %s was reminded less than a day ago: %w", id, ErrRemindedRecently)
	}
	to, readable, err := r.openRecipient(tx, recipient)
	if err != nil {
		return due, err
	}
	if !readable {
		return due, fmt.Errorf("invitation %s no longer holds who it is for: there is nobody to remind", id)
	}
	return InviteReminder{Invite: inv, To: to}, nil
}
