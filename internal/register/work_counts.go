// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE.

package register

import (
	"slices"

	"github.com/Privasys/container-app-register/internal/auth"
	"github.com/Privasys/container-app-register/internal/model"
	"github.com/Privasys/container-app-register/internal/store"
)

// RoleWork is how much waits for a person under one role they hold.
type RoleWork struct {
	Role string `json:"role"`
	// Waiting is the sum of the counts below.
	Waiting int `json:"waiting"`
	// Review counts the proposals awaiting a decision in the workflows the
	// role decides, but for the person's own where the workflow wants
	// independence.
	Review int `json:"review"`
	// Records counts, by the pack's work_counts name, the records waiting
	// for the role within its scope.
	Records map[string]int `json:"records,omitempty"`
}

// WorkCounts is a person's waiting work across the roles they hold.
type WorkCounts struct {
	Roles []RoleWork `json:"roles"`
	// Counterparty counts the proposals waiting on the person's own
	// answer, whatever role they act in.
	Counterparty int `json:"counterparty"`
}

// maxWorkCount bounds a count of records: past it, the count says "at
// least" this many.
const maxWorkCount = 1000

// WorkCounts counts, for each role the caller holds, the work waiting for
// them as if acting in it: counts only, nothing about the items.
func (r *Register) WorkCounts(p *auth.Principal) (*WorkCounts, error) {
	out := &WorkCounts{Roles: []RoleWork{}}
	byWorkflow := map[string]int{}
	ownByWorkflow := map[string]int{}
	err := r.st.Do(func(tx *store.Tx) error {
		count := func(where string, into map[string]int) error {
			rows, err := tx.Query("SELECT workflow, COUNT(*) AS n FROM `tasks` WHERE tenant = " + store.Lit(p.Tenant) +
				" AND state = " + store.Lit(model.TaskAwaitingReview) + where + " GROUP BY workflow")
			if err != nil {
				return err
			}
			for _, row := range rows {
				into[row.Str("workflow")] = int(row.Int("n"))
			}
			return nil
		}
		if err := count("", byWorkflow); err != nil {
			return err
		}
		if err := count(" AND proposer_sub = "+store.Lit(p.Sub), ownByWorkflow); err != nil {
			return err
		}
		row, err := tx.QueryOne("SELECT COUNT(*) AS n FROM `tasks` WHERE counterparty = " + store.Lit(p.Sub) +
			" AND tenant = " + store.Lit(p.Tenant) + " AND state = " + store.Lit(model.TaskAwaitingCounterparty))
		if err != nil {
			return err
		}
		if row != nil {
			out.Counterparty = int(row.Int("n"))
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	level, withheld, from := p.Narrowing()
	for _, role := range p.Roles {
		as, err := r.pk.Model().Resolve(&auth.Identity{Sub: p.Sub, Display: p.Display, Email: p.Email, Granted: p.Roles,
			Level: level, Withheld: withheld, WithheldFrom: from}, p.Tenant, role)
		if err != nil {
			return nil, err
		}
		w := RoleWork{Role: role}
		for _, wf := range r.pk.Workflows {
			if !as.CanOn(auth.PermApprove, wf.Name) || !slices.Contains(wf.ApproveRoles, role) {
				continue
			}
			w.Review += byWorkflow[wf.Name]
			if wf.Independence {
				w.Review -= ownByWorkflow[wf.Name]
			}
		}
		w.Waiting = w.Review
		for _, wc := range r.pk.WorkCounts {
			if wc.Role != role || !as.CanOn(auth.PermRead, wc.Class) {
				continue
			}
			n := 0
			for n < maxWorkCount {
				page, err := r.ListObjects(as, ListFilter{Class: wc.Class, Status: wc.Status, Match: wc.Match, Limit: 500, Offset: n})
				if err != nil {
					return nil, err
				}
				n += len(page)
				if len(page) < 500 {
					break
				}
			}
			if w.Records == nil {
				w.Records = map[string]int{}
			}
			w.Records[wc.Name] = min(n, maxWorkCount)
			w.Waiting += w.Records[wc.Name]
		}
		out.Roles = append(out.Roles, w)
	}
	return out, nil
}
