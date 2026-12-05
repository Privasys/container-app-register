// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE.

package register

import (
	"fmt"
	"strings"

	"github.com/Privasys/container-app-register/internal/auth"
	"github.com/Privasys/container-app-register/internal/model"
	"github.com/Privasys/container-app-register/internal/pack"
	"github.com/Privasys/container-app-register/internal/store"
)

// OrganisationHistoryEntry is one change to an organisation's membership,
// laid out to read: what was done, when, by whom, and, for a caller whose
// role sees actors, the person by name.
type OrganisationHistoryEntry struct {
	TxID    string       `json:"txid"`
	Kind    string       `json:"kind"`
	At      int64        `json:"at"`
	Summary string       `json:"summary"`
	Author  model.Author `json:"author"`
	Actor   *Actor       `json:"actor,omitempty"`
	// Invite is the invitation the change is about, when it is about one.
	Invite string `json:"invite,omitempty"`
}

// OrganisationHistory lists the changes to an organisation's membership,
// newest first: invitations into it issued, withdrawn, reminded and used,
// administrators named and stood down, people removed, roles withdrawn.
// They are the transactions that relate to organisation:<key>, so changes
// made before those refs were written are not listed, nor those of an
// organisation whose key is too long for the ref index (organisationRefs).
//
// The explorer and a role with organisation_members read any
// organisation's; its own people read it as the pack's
// organisations.history says (members, administrators, or none).
func (r *Register) OrganisationHistory(p *auth.Principal, organisation string, limit, offset int) ([]OrganisationHistoryEntry, error) {
	var out []OrganisationHistoryEntry
	err := r.st.Do(func(tx *store.Tx) error {
		if err := r.mayReadOrganisationHistory(tx, p, organisation); err != nil {
			return err
		}
		stmt := fmt.Sprintf("SELECT t.* FROM `transactions` AS t JOIN `tx_refs` AS r ON r.txid = t.txid"+
			" WHERE t.tenant = %s AND r.ref_type = %s AND r.target = %s ORDER BY t.seq DESC LIMIT %d OFFSET %d",
			store.Lit(p.Tenant), store.Lit(model.RefRelates), store.Lit("organisation:"+organisation),
			clampLimit(limit), max(offset, 0))
		rows, err := tx.Query(stmt)
		if err != nil {
			return err
		}
		txns := make([]*model.Transaction, 0, len(rows))
		for _, row := range rows {
			txn, err := decodeTransaction(row)
			if err != nil {
				return err
			}
			txns = append(txns, txn)
		}
		actors, err := r.actorsIn(tx, p, txns)
		if err != nil {
			return err
		}
		out = make([]OrganisationHistoryEntry, 0, len(txns))
		for _, t := range txns {
			e := OrganisationHistoryEntry{
				TxID: t.TxID, Kind: t.Envelope.Kind, At: t.Envelope.Timestamp,
				Summary: firstLine(t.Envelope.Message), Author: t.Envelope.Author,
				Actor: actors[t.TxID],
			}
			e.Author.Display = ""
			for _, ref := range t.Envelope.Refs {
				if id, ok := strings.CutPrefix(ref.Target, "invite:"); ok && ref.Type == model.RefRelates {
					e.Invite = id
				}
			}
			out = append(out, e)
		}
		return nil
	})
	return out, err
}

// mayReadOrganisationHistory admits the explorer, a role with
// organisation_members, and the organisation's own people as the pack says.
func (r *Register) mayReadOrganisationHistory(tx *store.Tx, p *auth.Principal, organisation string) error {
	if p.Can(auth.PermExplorer) || p.Can(auth.PermOrganisationMembers) {
		return nil
	}
	refused := fmt.Errorf("%s may not read the history of organisation %s", p.Acting, organisation)
	switch r.pk.OrganisationHistoryReaders() {
	case pack.HistoryAdmins:
		admin, err := r.isOrganisationAdmin(tx, p.Tenant, p.Sub, organisation)
		if err != nil {
			return err
		}
		if !admin {
			return refused
		}
		return nil
	case pack.HistoryMembers:
		row, err := tx.QueryOne("SELECT sub FROM `affiliations` WHERE tenant = " + store.Lit(p.Tenant) +
			" AND sub = " + store.Lit(p.Sub) + " AND organisation = " + store.Lit(organisation))
		if err != nil {
			return err
		}
		if row == nil {
			return refused
		}
		return nil
	}
	return refused
}

func firstLine(s string) string {
	line, _, _ := strings.Cut(s, "\n")
	return line
}
