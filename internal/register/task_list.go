// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE.

package register

import (
	"fmt"
	"slices"
	"sort"
	"strings"

	"github.com/Privasys/container-app-register/internal/auth"
	"github.com/Privasys/container-app-register/internal/model"
	"github.com/Privasys/container-app-register/internal/store"
)

type TaskFilter struct {
	Links                           []ProjectionLink
	States, Workflows, SearchFields []string
	Search, Order                   string
	RelatedClass, RelatedField      string
	Mine                            bool
	Limit, Offset                   int
}

type TaskSummary struct {
	Links map[string]map[string]any `json:"links,omitempty"`
	*model.Task
	Related map[string]any `json:"related,omitempty"`
}

type TaskPage struct {
	Tasks []TaskSummary `json:"tasks"`
	Count int           `json:"count"`
	Total int           `json:"total"`
	// TotalCapped says the listing holds more than Total: a count stops
	// at listCap rather than read on.
	TotalCapped bool `json:"total_capped,omitempty"`
	// Searched is how many of the most recent proposals a text search
	// looked through, when it stopped at searchCap.
	Searched   int  `json:"searched,omitempty"`
	NextOffset *int `json:"next_offset,omitempty"`
}

// A listing counts at most listCap rows, and a text search, which must
// open each proposal, looks through at most the searchCap most recent.
var (
	listCap   = 1000
	searchCap = 250
)

// ListTaskPage lists the proposals the caller may see, as Tasks does: each
// source the caller sees (their own, those waiting on their answer, and
// each workflow the acting role decides) is read through its own index in
// the listing's order, as far as the page or the count needs, and the
// sources are merged in memory. Only the page is then read in full.
func (r *Register) ListTaskPage(p *auth.Principal, f TaskFilter) (TaskPage, error) {
	page := TaskPage{Tasks: []TaskSummary{}}
	received := false
	switch f.Order {
	case "", "updated":
	case "received":
		received = true
	default:
		return page, fmt.Errorf("invalid task order %q", f.Order)
	}
	limit, offset := clampLimit(f.Limit), max(f.Offset, 0)
	term := strings.ToLower(strings.TrimSpace(f.Search))
	reach := max(offset+limit, listCap) + 1
	if term != "" {
		reach = searchCap + 1
	}
	states := f.States
	if len(states) == 0 {
		states = []string{""}
	}
	tenant := "tenant = " + store.Lit(p.Tenant)
	type source struct{ where, index []string }
	var sources []source
	add := func(where, index []string) {
		for _, state := range states {
			w, ix := append([]string{}, where...), append([]string{}, index...)
			if state != "" {
				w = append(w, "state = "+store.Lit(state))
				ix = append(ix, "state")
			}
			sources = append(sources, source{appendIn(w, "workflow", f.Workflows), ix})
		}
	}
	own := []string{tenant, "proposer_sub = " + store.Lit(p.Sub)}
	switch {
	case f.Mine:
		add(own, []string{"tenant", "proposer_sub"})
	case p.Can(auth.PermExplorer):
		add([]string{tenant}, []string{"tenant"})
	default:
		add(own, []string{"tenant", "proposer_sub"})
		for _, wf := range r.decidedWorkflows(p) {
			if len(f.Workflows) == 0 || slices.Contains(f.Workflows, wf) {
				add([]string{tenant, "workflow = " + store.Lit(wf)}, []string{"tenant", "workflow"})
			}
		}
	}

	type candidate struct {
		id               string
		created, updated int64
	}
	seen := map[string]bool{}
	var candidates []candidate
	keep := func(rows []store.Row) {
		for _, row := range rows {
			if id := row.Str("id"); !seen[id] && row.Str("tenant") == p.Tenant {
				seen[id] = true
				candidates = append(candidates, candidate{id, row.Int("created_at"), row.Int("updated_at")})
			}
		}
	}
	for _, src := range sources {
		// Ordered by the columns of the index the conditions fix, so the
		// engine reads in index order and stops at the reach.
		order := append(src.index, "updated_at")
		if received {
			order = []string{"created_at"}
		}
		direction := " DESC"
		if received {
			direction = " ASC"
		}
		for i := range order {
			order[i] += direction
		}
		rows, err := r.st.Query(fmt.Sprintf("SELECT id, tenant, created_at, updated_at FROM `tasks` WHERE %s ORDER BY %s LIMIT %d",
			joinAnd(src.where), strings.Join(order, ", "), reach))
		if err != nil {
			return page, err
		}
		keep(rows)
	}
	if !f.Mine && !p.Can(auth.PermExplorer) {
		// By the counterparty alone, so the engine reads its own index, as
		// Tasks does; the rest is checked here.
		where := appendIn([]string{"counterparty = " + store.Lit(p.Sub)}, "state", f.States)
		rows, err := r.st.Query("SELECT id, tenant, workflow, created_at, updated_at FROM `tasks` WHERE " + joinAnd(where))
		if err != nil {
			return page, err
		}
		kept := rows[:0]
		for _, row := range rows {
			if len(f.Workflows) == 0 || slices.Contains(f.Workflows, row.Str("workflow")) {
				kept = append(kept, row)
			}
		}
		keep(kept)
	}
	sort.SliceStable(candidates, func(i, j int) bool {
		a, b := candidates[i], candidates[j]
		if received {
			return a.created < b.created || a.created == b.created && a.id < b.id
		}
		return a.updated > b.updated || a.updated == b.updated && a.id > b.id
	})
	if len(candidates) >= reach {
		candidates = candidates[:reach-1]
		if term != "" {
			page.Searched = len(candidates)
		} else {
			page.TotalCapped = true
		}
	}
	if term == "" {
		page.Total = len(candidates)
		candidates = candidates[min(offset, len(candidates)):min(offset+limit, len(candidates))]
	}

	err := r.st.Do(func(tx *store.Tx) error {
		related := map[string]map[string]any{}
		links := projectionCache{}
		for start := 0; start < len(candidates); start += limit {
			ids := make([]string, 0, limit)
			for _, c := range candidates[start:min(start+limit, len(candidates))] {
				ids = append(ids, store.Lit(c.id))
			}
			rows, err := tx.Query("SELECT * FROM `tasks` WHERE id IN (" + strings.Join(ids, ", ") + ")")
			if err != nil {
				return err
			}
			byID := make(map[string]store.Row, len(rows))
			for _, row := range rows {
				byID[row.Str("id")] = row
			}
			for _, c := range candidates[start:min(start+limit, len(candidates))] {
				row := byID[c.id]
				if row == nil {
					continue
				}
				entry, err := r.taskSummary(tx, p, f, row, related, links)
				if err != nil {
					return err
				}
				if term != "" {
					if !entry.matches(term, f.SearchFields) {
						continue
					}
					page.Total++
					if page.Total <= offset || len(page.Tasks) == limit {
						continue
					}
				}
				if entry.Supersedes, err = supersededBy(tx, entry.TxID); err != nil {
					return err
				}
				page.Tasks = append(page.Tasks, entry)
			}
		}
		return nil
	})
	page.Count = len(page.Tasks)
	// A capped total is a floor: a full page may have more behind it.
	if page.Count > 0 && (offset+page.Count < page.Total || page.TotalCapped && page.Count == limit) {
		next := offset + page.Count
		page.NextOffset = &next
	}
	return page, err
}

func (r *Register) taskSummary(tx *store.Tx, p *auth.Principal, f TaskFilter, row store.Row,
	related map[string]map[string]any, links projectionCache) (TaskSummary, error) {
	task, err := decodeTask(row)
	if err != nil {
		return TaskSummary{}, err
	}
	if err := r.openProposal(tx, p, task, row.Bytes("payload")); err != nil {
		return TaskSummary{}, err
	}
	ref := task.ObjectID
	if f.RelatedField != "" {
		if value, ok := unwrap(task.Payload[f.RelatedField]).(string); ok && value != "" {
			ref = value
		}
	}
	if ref != "" && f.RelatedClass != "" {
		if _, cached := related[ref]; !cached {
			projection, err := r.readProjection(tx, p, f.RelatedClass, ref)
			if err != nil {
				return TaskSummary{}, err
			}
			related[ref] = projection
		}
	}
	entry := TaskSummary{Task: task, Related: related[ref]}
	entry.Links, err = r.projectionLinks(tx, p, f.Links, entry.Payload, entry.Related, links)
	return entry, err
}

// decidedWorkflows names the workflows the acting role may decide.
func (r *Register) decidedWorkflows(p *auth.Principal) []string {
	var out []string
	for _, wf := range r.pk.Workflows {
		if p.CanOn(auth.PermApprove, wf.Name) && containsString(wf.ApproveRoles, p.Acting) {
			out = append(out, wf.Name)
		}
	}
	return out
}

func appendIn(where []string, column string, values []string) []string {
	if len(values) == 0 {
		return where
	}
	literals := make([]string, len(values))
	for i, value := range values {
		literals[i] = store.Lit(value)
	}
	return append(where, column+" IN ("+strings.Join(literals, ", ")+")")
}

func (entry TaskSummary) matches(term string, fields []string) bool {
	contains := func(value any) bool {
		text, ok := unwrap(value).(string)
		return ok && strings.Contains(strings.ToLower(text), term)
	}
	if contains(entry.ID) || contains(entry.Message) {
		return true
	}
	for _, field := range fields {
		if alias, name, linked := strings.Cut(field, "."); linked && contains(entry.Links[alias][name]) {
			return true
		}
		if contains(entry.Payload[field]) || contains(entry.Related[field]) {
			return true
		}
	}
	return false
}

func (r *Register) readProjection(tx *store.Tx, p *auth.Principal, className, id string) (map[string]any, error) {
	class := r.pk.Class(className)
	if class == nil || !p.CanOn(auth.PermRead, className) {
		return nil, nil
	}
	row, err := tx.QueryOne("SELECT * FROM " + store.Ident(class.QueryTable()) + " WHERE tenant = " + store.Lit(p.Tenant) + " AND object_id = " + store.Lit(id))
	if err != nil || row == nil {
		return nil, err
	}
	if err := r.checkScope(tx, p, class, id); err != nil {
		return nil, nil
	}
	out := map[string]any{}
	for _, proj := range class.Compiled().Projections() {
		if value := row[proj.Column]; value != nil {
			out[proj.Column] = value
		}
	}
	return out, nil
}

// supersededBy is the proposals the proposal filed in transaction txid
// replaces: a filing made again in answer to one returned.
func supersededBy(tx *store.Tx, txid string) ([]string, error) {
	refs, err := tx.Query("SELECT target FROM tx_refs WHERE txid = " + store.Lit(txid) + " AND ref_type = 'supersedes'")
	if err != nil {
		return nil, err
	}
	var out []string
	for _, ref := range refs {
		out = append(out, ref.Str("target"))
	}
	return out, nil
}
