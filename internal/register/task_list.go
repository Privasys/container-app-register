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
	Tasks      []TaskSummary `json:"tasks"`
	Count      int           `json:"count"`
	Total      int           `json:"total"`
	NextOffset *int          `json:"next_offset,omitempty"`
}

// ListTaskPage applies the same visibility as Tasks before counting or searching.
func (r *Register) ListTaskPage(p *auth.Principal, f TaskFilter) (TaskPage, error) {
	page := TaskPage{Tasks: []TaskSummary{}}
	order := "updated_at DESC, id DESC"
	switch f.Order {
	case "", "updated":
	case "received":
		order = "created_at ASC, id ASC"
	default:
		return page, fmt.Errorf("invalid task order %q", f.Order)
	}
	where := []string{"tenant = " + store.Lit(p.Tenant)}
	if f.Mine {
		where = append(where, "proposer_sub = "+store.Lit(p.Sub))
	} else if !p.Can(auth.PermExplorer) {
		// As for one proposal: the caller's own, those waiting on their
		// answer, and those in the workflows the acting role decides.
		visible := []string{"proposer_sub = " + store.Lit(p.Sub), "counterparty = " + store.Lit(p.Sub)}
		if decided := r.decidedWorkflows(p); len(decided) > 0 {
			visible = appendIn(visible, "workflow", decided)
		}
		where = append(where, "("+strings.Join(visible, " OR ")+")")
	}
	where = appendIn(where, "state", f.States)
	where = appendIn(where, "workflow", f.Workflows)
	from := " FROM `tasks` WHERE " + joinAnd(where)
	limit, offset := clampLimit(f.Limit), max(f.Offset, 0)
	term := strings.ToLower(strings.TrimSpace(f.Search))
	err := r.st.Do(func(tx *store.Tx) error {
		query := "SELECT *" + from + " ORDER BY " + order
		if term == "" {
			counter, err := tx.QueryOne("SELECT COUNT(*) AS n" + from)
			if err != nil {
				return err
			}
			page.Total = int(counter.Int("n"))
			query += fmt.Sprintf(" LIMIT %d OFFSET %d", limit, offset)
		}
		rows, err := tx.Query(query)
		if err != nil {
			return err
		}
		related := map[string]map[string]any{}
		links := projectionCache{}
		for _, row := range rows {
			task, err := decodeTask(row)
			if err != nil {
				return err
			}
			if err := r.openProposal(tx, p, task, row.Bytes("payload")); err != nil {
				return err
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
						return err
					}
					related[ref] = projection
				}
			}
			entry := TaskSummary{Task: task, Related: related[ref]}
			entry.Links, err = r.projectionLinks(tx, p, f.Links, entry.Payload, entry.Related, links)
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
			if entry.Supersedes, err = supersededBy(tx, task.TxID); err != nil {
				return err
			}
			page.Tasks = append(page.Tasks, entry)
		}
		return nil
	})
	page.Count = len(page.Tasks)
	if page.Count > 0 && offset+page.Count < page.Total {
		next := offset + page.Count
		page.NextOffset = &next
	}
	return page, err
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
