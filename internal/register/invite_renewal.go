// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE.

package register

import (
	"fmt"
	"strings"

	"github.com/Privasys/container-app-register/internal/auth"
	"github.com/Privasys/container-app-register/internal/model"
	"github.com/Privasys/container-app-register/internal/store"
)

// Renewal: an invitation that replaces another.
//
// Renewing was a withdrawal and a new invitation, with nothing to link
// them, so a page listing what still needs doing could only guess that an
// expired invitation had been dealt with. A renewal names the invitation it
// replaces: the register checks the caller's party issued it, withdraws it
// in the same transaction if it is still open, and keeps the link, so both
// invitations carry it and the log relates the renewal to the old one.

// inviteRenewal is the invitation a new one renews.
type inviteRenewal struct {
	old *Invite
}

// renewalOf finds the invitation id that the caller would renew, and
// refuses it unless the caller's party issued it, nobody has used it,
// nothing has renewed it yet, and the renewal is for the same person: an
// emailed invitation is renewed by email to the same address, while the
// register still holds it, and a link by a link.
func (r *Register) renewalOf(tx *store.Tx, p *auth.Principal, id string, to *InviteRecipient) (*inviteRenewal, error) {
	row, err := tx.QueryOne("SELECT * FROM `invites` WHERE id = " + store.Lit(id) +
		" AND tenant = " + store.Lit(p.Tenant))
	if err != nil {
		return nil, err
	}
	if row == nil {
		return nil, fmt.Errorf("no such invitation to renew")
	}
	old := r.decodeInvite(row)
	if err := r.inviteOrganisationOf(tx, old); err != nil {
		return nil, err
	}
	if err := r.inviteAppointmentOf(tx, old); err != nil {
		return nil, err
	}
	if ours, err := r.issuedByParty(tx, p, row, old); err != nil {
		return nil, err
	} else if !ours {
		return nil, fmt.Errorf("%s may not renew this invitation: another party issued it", p.Acting)
	}
	if old.Status == "used" {
		return nil, fmt.Errorf("invitation %s was used: there is nothing to renew", id)
	}
	if err := r.inviteRenewalOf(tx, old); err != nil {
		return nil, err
	}
	if old.RenewedBy != "" {
		return nil, fmt.Errorf("invitation %s is already renewed, by invitation %s", id, old.RenewedBy)
	}
	if err := r.samePerson(tx, id, to); err != nil {
		return nil, err
	}
	return &inviteRenewal{old: old}, nil
}

// samePerson refuses a renewal that is not for the person the invitation
// was for. Who an emailed invitation was for is destroyed once it expires
// or is withdrawn; from then on it cannot be renewed, only issued afresh.
// The refusals never say the address.
func (r *Register) samePerson(tx *store.Tx, id string, to *InviteRecipient) error {
	row, err := tx.QueryOne("SELECT * FROM `invite_recipients` WHERE id = " + store.Lit(id))
	if err != nil {
		return err
	}
	if row == nil {
		if to != nil {
			return fmt.Errorf("invitation %s was issued as a link: a renewal of it is a link too", id)
		}
		return nil
	}
	was, readable, err := r.openRecipient(tx, row)
	if err != nil {
		return err
	}
	if !readable {
		return fmt.Errorf("invitation %s no longer holds who it was for: issue a new invitation instead of renewing it", id)
	}
	if to == nil || !strings.EqualFold(strings.TrimSpace(to.Email), strings.TrimSpace(was.Email)) {
		return fmt.Errorf("a renewal of invitation %s goes to the person it was for: send it to the same address", id)
	}
	return nil
}

// matches refuses a renewal that is not for the organisation, role and
// appointment of the invitation it renews. A nil renewal matches anything.
func (rn *inviteRenewal) matches(role string, org *inviteOrganisation, appt *inviteAppointment) error {
	if rn == nil {
		return nil
	}
	key, class, appointment := "", "", ""
	if org != nil {
		key = org.key
	}
	if appt != nil {
		class, appointment = appt.class, appt.key
	}
	switch {
	case key != rn.old.Organisation:
		return fmt.Errorf("a renewal is for the organisation of the invitation it renews (%s)", orDefault(rn.old.Organisation, "none"))
	case role != rn.old.Role:
		return fmt.Errorf("a renewal is for the role of the invitation it renews (%s)", orDefault(rn.old.Role, "none"))
	case class != rn.old.AppointmentClass || appointment != rn.old.Appointment:
		return fmt.Errorf("a renewal is for the appointment of the invitation it renews (%s)", orDefault(rn.old.Appointment, "none"))
	}
	return nil
}

// renewalOps returns the writes that link invitation id to the invitation
// old it renews and, when old is still open, withdraw it, with the key
// scope to forget once they commit.
func (r *Register) renewalOps(tx *store.Tx, by, id string, old *Invite, at int64) ([]model.WriteOp, string, error) {
	ops := []model.WriteOp{{
		Table: "invite_renewals", Key: map[string]any{"id": old.ID},
		Values: map[string]any{"renewed_by": id, "txid": model.TxIDPlaceholder},
	}}
	if old.Status != "open" {
		return ops, "", nil
	}
	withdraw, scope, err := r.withdrawOps(tx, by, old.ID, fmt.Sprintf("Renewed by invitation %s.", id), at)
	if err != nil {
		return nil, "", err
	}
	return append(ops, withdraw...), scope, nil
}

// inviteRenewalOf fills which invitation an invitation renews, and which
// renews it.
func (r *Register) inviteRenewalOf(tx *store.Tx, inv *Invite) error {
	row, err := tx.QueryOne("SELECT renewed_by FROM `invite_renewals` WHERE id = " + store.Lit(inv.ID))
	if err != nil {
		return err
	}
	if row != nil {
		inv.RenewedBy = row.Str("renewed_by")
	}
	row, err = tx.QueryOne("SELECT id FROM `invite_renewals` WHERE renewed_by = " + store.Lit(inv.ID))
	if err != nil {
		return err
	}
	if row != nil {
		inv.Renews = row.Str("id")
	}
	return nil
}
