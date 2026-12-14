// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE.

package register

import (
	"errors"
	"fmt"
	"reflect"
	"slices"
	"sort"
	"strings"

	"github.com/Privasys/container-app-register/internal/auth"
	"github.com/Privasys/container-app-register/internal/model"
	"github.com/Privasys/container-app-register/internal/pack"
	"github.com/Privasys/container-app-register/internal/store"
)

var ErrUnavailableReturn = errors.New("this returned filing is no longer available to resume")

// ResumableTask returns a live return that this caller can act on.
func (r *Register) ResumableTask(p *auth.Principal, id string) (*model.Task, error) {
	var task *model.Task
	err := r.st.Do(func(tx *store.Tx) error {
		var err error
		task, err = r.resumableTask(tx, p, id)
		return err
	})
	return task, err
}

func (r *Register) resumableTask(tx *store.Tx, p *auth.Principal, id string) (*model.Task, error) {
	row, err := tx.QueryOne("SELECT * FROM tasks WHERE tenant = " + store.Lit(p.Tenant) +
		" AND state = 'returned' AND id = " + store.Lit(id))
	if err != nil {
		return nil, err
	}
	if row == nil {
		return nil, ErrUnavailableReturn
	}
	return r.checkResumable(tx, p, row)
}

func (r *Register) checkResumable(tx *store.Tx, p *auth.Principal, row store.Row) (*model.Task, error) {
	task, err := r.checkFilingAccess(tx, p, row)
	if err != nil {
		return nil, err
	}
	replacement, err := tx.QueryOne("SELECT tasks.id FROM tx_refs JOIN tasks ON tasks.txid = tx_refs.txid" +
		" WHERE tx_refs.ref_type = 'supersedes' AND tx_refs.target = " + store.Lit(task.ID) +
		" AND tasks.tenant = " + store.Lit(p.Tenant) + " AND tasks.workflow = " + store.Lit(task.Workflow) + " LIMIT 1")
	if err != nil {
		return nil, err
	}
	if replacement != nil {
		return nil, ErrUnavailableReturn
	}
	return task, nil
}

func (r *Register) checkFilingAccess(tx *store.Tx, p *auth.Principal, row store.Row) (*model.Task, error) {
	workflow := row.Str("workflow")
	wf := r.pk.Workflow(workflow)
	if wf == nil || !p.CanOn(auth.PermPropose, workflow) || !slices.Contains(wf.ProposeRoles, p.Acting) {
		return nil, ErrUnavailableReturn
	}
	if row.Str("proposer_role") != p.Acting {
		return nil, ErrUnavailableReturn
	}
	proposal, err := r.transactionByID(tx, row.Str("txid"))
	if err != nil {
		return nil, err
	}
	organisation := ""
	if proposal != nil {
		organisation = proposal.Envelope.Author.Organisation
	}
	colleague := row.Str("proposer_sub") != p.Sub
	if organisation != "" {
		affiliations, err := r.affiliationsIn(tx, p.Tenant, p.Sub)
		if err != nil {
			return nil, err
		}
		if len(affiliations) != 1 || affiliations[0].Organisation != organisation ||
			(colleague && !slices.Contains(affiliations[0].Roles, p.Acting)) {
			return nil, ErrUnavailableReturn
		}
		if colleague {
			// A filing made under the filer's own grant of the role is
			// theirs, though the history names their organisation: only one
			// made under the role the organisation holds passes to colleagues.
			personal, err := tx.QueryOne("SELECT id FROM `members` WHERE tenant = " + store.Lit(p.Tenant) +
				" AND sub = " + store.Lit(row.Str("proposer_sub")) + " AND role = " + store.Lit(row.Str("proposer_role")) +
				" AND granted_at <= " + store.Lit(row.Int("created_at")) + " LIMIT 1")
			if err != nil {
				return nil, err
			}
			if personal != nil {
				return nil, ErrUnavailableReturn
			}
		}
	} else if colleague {
		return nil, ErrUnavailableReturn
	}

	task, err := decodeTask(row)
	if err != nil {
		return nil, err
	}
	if err := r.openProposal(tx, p, task, row.Bytes("payload")); err != nil {
		return nil, err
	}
	if colleague && task.Redacted {
		return nil, ErrUnavailableReturn
	}
	class := r.pk.Class(wf.Class)
	if task.ObjectID != "" {
		if err := r.checkScope(tx, p, class, task.ObjectID); err != nil {
			return nil, ErrUnavailableReturn
		}
	} else {
		ok, err := r.inScope(tx, p, class, task.Payload)
		if err != nil {
			return nil, err
		}
		if !ok {
			return nil, ErrUnavailableReturn
		}
	}
	return task, nil
}

// A submitted replacement closes the return in the same transaction that
// records its supersedes reference. Reject a second or unrelated replacement.
func (r *Register) checkReplacement(tx *store.Tx, p *auth.Principal, wf *pack.Workflow, req ProposeRequest) error {
	seen := false
	for _, ref := range req.Refs {
		if ref.Type != model.RefSupersedes || !strings.HasPrefix(ref.Target, "task-") {
			continue
		}
		prior, err := r.resumableTask(tx, p, ref.Target)
		if err != nil {
			return err
		}
		if seen || prior.Workflow != wf.Name || prior.ObjectID != req.ObjectID {
			return ErrUnavailableReturn
		}
		seen = true
		for _, scope := range r.pk.ScopesFor(wf.Class, p.Acting) {
			if !reflect.DeepEqual(unwrap(prior.Payload[scope.Property]), unwrap(req.Payload[scope.Property])) {
				return ErrUnavailableReturn
			}
		}
	}
	return nil
}

// ListFilingWork lists the filings the caller can take up: their own, and
// those of colleagues in the one organisation they act for, when it holds
// the acting role. Each filer's proposals are read through the proposer
// index, state by state, so the listing never reads other organisations'
// filings. The oldest come first.
func (r *Register) ListFilingWork(p *auth.Principal, workflows []string, waiting bool, offset, limit int) (TaskPage, error) {
	page := TaskPage{Tasks: []TaskSummary{}}
	offset, limit = max(offset, 0), clampLimit(limit)
	reach := max(offset+limit, listCap) + 1
	states := []string{model.TaskReturned}
	if waiting {
		states = append(states, model.TaskProposed, model.TaskAwaitingCounterparty, model.TaskAwaitingReview)
	}
	err := r.st.Do(func(tx *store.Tx) error {
		filers := []string{p.Sub}
		affiliations, err := r.affiliationsIn(tx, p.Tenant, p.Sub)
		if err != nil {
			return err
		}
		if len(affiliations) == 1 && slices.Contains(affiliations[0].Roles, p.Acting) {
			rows, err := tx.Query("SELECT sub FROM `affiliations` WHERE tenant = " + store.Lit(p.Tenant) +
				" AND organisation = " + store.Lit(affiliations[0].Organisation))
			if err != nil {
				return err
			}
			for _, row := range rows {
				if sub := row.Str("sub"); sub != p.Sub {
					filers = append(filers, sub)
				}
			}
		}
		var rows []store.Row
		for _, filer := range filers {
			for _, state := range states {
				where := []string{"tenant = " + store.Lit(p.Tenant), "proposer_sub = " + store.Lit(filer),
					"state = " + store.Lit(state), "proposer_role = " + store.Lit(p.Acting)}
				got, err := tx.Query(fmt.Sprintf("SELECT * FROM `tasks` WHERE %s ORDER BY tenant, proposer_sub, state, updated_at LIMIT %d",
					joinAnd(appendIn(where, "workflow", workflows)), reach))
				if err != nil {
					return err
				}
				rows = append(rows, got...)
			}
		}
		sort.SliceStable(rows, func(i, j int) bool {
			a, b := rows[i], rows[j]
			return a.Int("updated_at") < b.Int("updated_at") || a.Int("updated_at") == b.Int("updated_at") && a.Str("id") < b.Str("id")
		})
		for _, row := range rows {
			if page.Total == max(listCap, offset+limit) {
				page.TotalCapped = true
				break
			}
			check := r.checkFilingAccess
			if row.Str("state") == model.TaskReturned {
				check = r.checkResumable
			}
			task, err := check(tx, p, row)
			if errors.Is(err, ErrUnavailableReturn) {
				continue
			}
			if err != nil {
				return err
			}
			page.Total++
			if page.Total > offset && len(page.Tasks) < limit {
				page.Tasks = append(page.Tasks, TaskSummary{Task: task})
			}
		}
		return nil
	})
	page.Count = len(page.Tasks)
	if page.Count > 0 && (offset+page.Count < page.Total || page.TotalCapped && page.Count == limit) {
		next := offset + page.Count
		page.NextOffset = &next
	}
	return page, err
}
