// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE.

package register

import (
	"encoding/hex"
	"fmt"
	"strconv"
	"strings"

	"github.com/Privasys/container-app-register/internal/auth"
	"github.com/Privasys/container-app-register/internal/checkpoint"
	"github.com/Privasys/container-app-register/internal/model"
	"github.com/Privasys/container-app-register/internal/pack"
	"github.com/Privasys/container-app-register/internal/store"
)

// The read surface. Listing, filtering, counting and joining run
// through the SQL layer, where every row returned has been re-read and
// re-verified through the ledger on the way out; history and proofs
// come from the ledger directly.

// ListFilter constrains a record listing.
type ListFilter struct {
	Class  string
	Status string
	// Match constrains projected columns to exact values.
	Match map[string]string
	// Search is a prefix match over the class's natural key.
	Search string
	// Text, with TextColumns, matches a record whose natural key starts
	// with it or whose named projected columns contain it.
	Text        string
	TextColumns []string
	Order       string
	Desc        bool
	Limit       int
	Offset      int
}

// ObjectSummary is a record's head, without its payload.
type ObjectSummary struct {
	model.Object
	Projection map[string]any            `json:"projection,omitempty"`
	Links      map[string]map[string]any `json:"links,omitempty"`
}

// ListObjects returns the head of every record of a class matching the
// filter.
func (r *Register) ListObjects(p *auth.Principal, f ListFilter) ([]ObjectSummary, error) {
	return r.listObjects(p, f, nil)
}

// ListObjectsWithCount returns the total for the caller's filtered scope,
// counted as far as listCap: capped says there are more.
func (r *Register) ListObjectsWithCount(p *auth.Principal, f ListFilter) (rows []ObjectSummary, total int, capped bool, err error) {
	rows, err = r.listObjects(p, f, &total)
	if total > listCap {
		total, capped = listCap, true
	}
	return rows, total, capped, err
}

func (r *Register) listObjects(p *auth.Principal, f ListFilter, total *int) ([]ObjectSummary, error) {
	class := r.pk.Class(f.Class)
	if class == nil {
		return nil, fmt.Errorf("no class named %q", f.Class)
	}
	if !p.CanOn(auth.PermRead, class.Name) {
		return nil, fmt.Errorf("%s may not read %s records", p.Acting, class.Name)
	}
	projections := map[string]bool{}
	for _, proj := range class.Compiled().Projections() {
		projections[proj.Column] = true
	}
	clauses := []string{"o.tenant = " + store.Lit(p.Tenant), "o.class = " + store.Lit(class.Name)}
	// The listing index serves a listing in one of the record orders with
	// no match on the projections; SQL serves the rest through its indexes.
	indexed := len(f.Match) == 0
	switch f.Order {
	case "", "updated_at", "natural_key", "status", "created_at":
	default:
		indexed = false
	}
	scoped := len(r.pk.ScopesFor(class.Name, p.Acting)) > 0
	// joined says whether a condition or the order reads the query table;
	// selective says whether SQL serves the listing.
	joined, selective := false, !indexed
	var inScope func(*textRow) bool
	if scoped && indexed {
		// The scope is checked in memory, against the listing indexes of
		// this class and of each class it is scoped through.
		var err error
		if inScope, err = r.scopeFilter(p, class); err != nil {
			return nil, err
		}
	} else if scoped {
		if err := r.st.Do(func(tx *store.Tx) error {
			clause, err := r.scopeClause(tx, p, class)
			if clause != "" {
				clauses = append(clauses, clause)
				joined = joined || strings.Contains(clause, "q.")
			}
			return err
		}); err != nil {
			return nil, err
		}
	}
	if f.Status != "" {
		clauses = append(clauses, "o.status = "+store.Lit(f.Status))
	}
	if f.Search != "" {
		clauses = append(clauses, "o.natural_key LIKE "+store.Lit(escapeLike(f.Search)+"%"))
	}
	for _, col := range f.TextColumns {
		if !projections[col] {
			return nil, fmt.Errorf("%s is not a queryable property of %s", col, class.Name)
		}
	}
	for _, col := range sortedKeys(f.Match) {
		if !projections[col] {
			return nil, fmt.Errorf("%s is not a queryable property of %s", col, class.Name)
		}
		clauses = append(clauses, "q."+store.Ident(col)+" = "+store.Lit(f.Match[col]))
		joined, selective = true, true
	}
	direction := "ASC"
	if f.Desc {
		direction = "DESC"
	}
	var orderBy []string
	switch f.Order {
	case "", "updated_at", "natural_key", "status", "created_at":
		col := f.Order
		if col == "" {
			col = "updated_at"
		}
		// The id settles ties, as the listing index does.
		orderBy = []string{"o." + store.Ident(col), "o.id"}
	default:
		if !projections[f.Order] {
			return nil, fmt.Errorf("%s is not a sortable property of %s", f.Order, class.Name)
		}
		orderBy = []string{"q." + store.Ident(f.Order), "o.id"}
		joined, selective = true, true
	}
	for i := range orderBy {
		orderBy[i] += " " + direction
	}
	order := strings.Join(orderBy, ", ")
	limit, offset := clampLimit(f.Limit), max(f.Offset, 0)
	text := strings.TrimSpace(f.Text)

	if selective {
		// A match, a scope or an order on the projections: SQL finds the
		// records through the indexes, and a text condition is checked on
		// just those.
		if text != "" {
			// Case does not matter: people type names as they remember them.
			like := escapeLike(strings.ToLower(text))
			ors := []string{"LOWER(o.natural_key) LIKE " + store.Lit(like+"%")}
			for _, col := range f.TextColumns {
				ors = append(ors, "LOWER(q."+store.Ident(col)+") LIKE "+store.Lit("%"+like+"%"))
				joined = true
			}
			clauses = append(clauses, "("+strings.Join(ors, " OR ")+")")
		}
		where := strings.Join(clauses, " AND ")
		if total != nil {
			from := "`objects` AS o"
			if joined {
				from += " JOIN " + store.Ident(class.QueryTable()) + " AS q ON q.object_id = o.id AND q.tenant = o.tenant"
			}
			// Counted only as far as the cap, so a broad filter never has
			// SQL count the whole class.
			rows, err := r.st.Query(fmt.Sprintf("SELECT COUNT(*) AS n FROM (SELECT o.id FROM %s WHERE %s LIMIT %d) AS c", from, where, listCap+1))
			if err != nil {
				return nil, err
			}
			*total = int(rows[0].Int("n"))
		}
		return r.listPage(class, projections, where, order, joined, limit, offset)
	}

	// Otherwise the listing index gives the candidates in order, already
	// narrowed by status, key and text; SQL reads them a batch at a time,
	// with every condition again, until the page is full.
	candidates, _, err := r.listCandidates(p.Tenant, class, f.Status, f.Search, text, f.TextColumns, f.Order, f.Desc, inScope)
	if err != nil {
		return nil, err
	}
	// The index has narrowed by the text and the scope, so the reads go by
	// key alone: a text condition here would have SQL read the whole query
	// table. The scope is a boundary, so each record served is checked
	// against it again, from the record itself: a stale index can drop a
	// record from a page, never show one outside the scope.
	if total != nil {
		*total = len(candidates)
	}
	out := []ObjectSummary{}
	for start := offset; start < len(candidates) && len(out) < limit; {
		ids := candidates[start:min(start+limit-len(out), len(candidates))]
		start += len(ids)
		lits := make([]string, len(ids))
		for i, id := range ids {
			lits[i] = store.Lit(id)
		}
		where := strings.Join(append(append([]string{}, clauses...), "o.id IN ("+strings.Join(lits, ", ")+")"), " AND ")
		got, err := r.listPage(class, projections, where, order, false, len(ids), 0)
		if err != nil {
			return nil, err
		}
		if scoped {
			kept := got[:0]
			if err := r.st.Do(func(tx *store.Tx) error {
				for _, s := range got {
					if err := r.checkScope(tx, p, class, s.ID); err == nil {
						kept = append(kept, s)
					}
				}
				return nil
			}); err != nil {
				return nil, err
			}
			got = kept
		}
		out = append(out, got...)
	}
	return out, nil
}

// listPage runs one listing query.
func (r *Register) listPage(class *pack.Class, projections map[string]bool, where, order string, joined bool, limit, offset int) ([]ObjectSummary, error) {
	page := fmt.Sprintf("LIMIT %d OFFSET %d", limit, offset)
	qt := store.Ident(class.QueryTable())
	if !joined {
		// The page from the records alone, then the projections of just
		// those records, by their key.
		rows, err := r.st.Query("SELECT o.* FROM `objects` AS o WHERE " + where + " ORDER BY " + order + " " + page)
		if err != nil {
			return nil, err
		}
		out := make([]ObjectSummary, 0, len(rows))
		ids := make([]string, 0, len(rows))
		for _, row := range rows {
			out = append(out, ObjectSummary{Object: decodeObject(row), Projection: map[string]any{}})
			ids = append(ids, store.Lit(row.Str("id")))
		}
		if len(ids) == 0 {
			return out, nil
		}
		qrows, err := r.st.Query("SELECT * FROM " + qt + " WHERE object_id IN (" + strings.Join(ids, ", ") + ")")
		if err != nil {
			return nil, err
		}
		byID := make(map[string]store.Row, len(qrows))
		for _, row := range qrows {
			byID[row.Str("object_id")] = row
		}
		for i := range out {
			row := byID[out[i].ID]
			for col := range projections {
				if v, ok := row[col]; ok {
					out[i].Projection[col] = v
				}
			}
		}
		return out, nil
	}

	// A condition on the projections: the query table's indexes find the
	// records, and each is joined to its object by key. The engine has no
	// statistics to choose this order for itself.
	stmt := fmt.Sprintf(
		"SELECT /*+ JOIN_ORDER(q, o) LOOKUP_JOIN(q, o) */ o.*, q.* FROM `objects` AS o JOIN %s AS q ON q.object_id = o.id WHERE %s ORDER BY %s %s",
		qt, where, order, page)
	rows, err := r.st.Query(stmt)
	if err != nil {
		return nil, err
	}
	out := make([]ObjectSummary, 0, len(rows))
	for _, row := range rows {
		summary := ObjectSummary{Object: decodeObject(row), Projection: map[string]any{}}
		for col := range projections {
			if v, ok := row[col]; ok {
				summary.Projection[col] = v
			}
		}
		out = append(out, summary)
	}
	return out, nil
}

func decodeObject(row store.Row) model.Object {
	return model.Object{
		ID: row.Str("id"), Tenant: row.Str("tenant"), Class: row.Str("class"),
		NaturalKey: row.Str("natural_key"), HeadVersion: row.Uint("head_version"),
		Status: row.Str("status"), CreatedAt: row.Int("created_at"), UpdatedAt: row.Int("updated_at"),
		CreatedTx: row.Str("created_tx"), UpdatedTx: row.Str("updated_tx"), Erased: row.Bool("erased"),
	}
}

// RecordView is a record's head with its payload, as one caller may see
// it.
type RecordView struct {
	Object  model.Object         `json:"object"`
	Version *model.RecordVersion `json:"version"`
}

// GetObject returns a record's head.
func (r *Register) GetObject(p *auth.Principal, objectID string) (*RecordView, error) {
	var out *RecordView
	err := r.st.Do(func(tx *store.Tx) error {
		row, err := r.objectRow(tx, p.Tenant, objectID)
		if err != nil {
			return err
		}
		obj := decodeObject(row)
		class := r.pk.Class(obj.Class)
		if class == nil {
			return fmt.Errorf("this register no longer declares class %q", obj.Class)
		}
		if !p.CanOn(auth.PermRead, class.Name) {
			return fmt.Errorf("%s may not read %s records", p.Acting, class.Name)
		}
		if err := r.checkScope(tx, p, class, objectID); err != nil {
			return err
		}
		version, err := r.versionAt(tx, p, class, objectID, obj.HeadVersion)
		if err != nil {
			return err
		}
		out = &RecordView{Object: obj, Version: version}
		return nil
	})
	return out, err
}

// GetVersion returns one historical version of a record.
func (r *Register) GetVersion(p *auth.Principal, objectID string, version uint64) (*RecordView, error) {
	var out *RecordView
	err := r.st.Do(func(tx *store.Tx) error {
		row, err := r.objectRow(tx, p.Tenant, objectID)
		if err != nil {
			return err
		}
		obj := decodeObject(row)
		class := r.pk.Class(obj.Class)
		if class == nil || !p.CanOn(auth.PermRead, obj.Class) {
			return fmt.Errorf("%s may not read %s records", p.Acting, obj.Class)
		}
		if err := r.checkScope(tx, p, class, objectID); err != nil {
			return err
		}
		v, err := r.versionAt(tx, p, class, objectID, version)
		if err != nil {
			return err
		}
		out = &RecordView{Object: obj, Version: v}
		return nil
	})
	return out, err
}

func (r *Register) versionAt(tx *store.Tx, p *auth.Principal, class *pack.Class, objectID string, version uint64) (*model.RecordVersion, error) {
	row, err := tx.QueryOne("SELECT * FROM `record_versions` WHERE object_id = " + store.Lit(objectID) +
		" AND version = " + store.Lit(version))
	if err != nil {
		return nil, err
	}
	if row == nil {
		return nil, fmt.Errorf("%s has no version %d", objectID, version)
	}
	if row.Bool("pruned") {
		return nil, &PruneError{ObjectID: objectID, Version: version, Policy: row.Str("prune_policy")}
	}
	return r.readVersion(tx, p, class, row)
}

// HistoryEntry pairs a record version with the transaction that wrote
// it, which is what makes the timeline readable: what changed, and why.
type HistoryEntry struct {
	Version     *model.RecordVersion `json:"version"`
	Transaction *model.Transaction   `json:"transaction,omitempty"`
	Diff        map[string][2]any    `json:"diff,omitempty"`
	// Actor is who made the change, for a role that sees actors.
	Actor *Actor `json:"actor,omitempty"`
	// ProposerActor is who proposed what the change approved, for a role
	// that sees actors: the person who filed, beside the one who decided.
	ProposerActor *Actor `json:"proposer_actor,omitempty"`
	OlderVersion  uint64 `json:"older_version,omitempty"`
}

type HistoryFilter struct {
	Before  uint64
	Version uint64
	Limit   int
}

type HistoryPage struct {
	History    []HistoryEntry `json:"history"`
	Count      int            `json:"count"`
	NextBefore uint64         `json:"next_before,omitempty"`
}

// History returns a record's whole timeline, newest first.
func (r *Register) History(p *auth.Principal, objectID string) ([]HistoryEntry, error) {
	page, err := r.history(p, objectID, nil)
	return page.History, err
}

// PagedHistory reads a bounded range or one selected version.
func (r *Register) PagedHistory(p *auth.Principal, objectID string, filter HistoryFilter) (HistoryPage, error) {
	return r.history(p, objectID, &filter)
}

func (r *Register) history(p *auth.Principal, objectID string, filter *HistoryFilter) (HistoryPage, error) {
	var out HistoryPage
	err := r.st.Do(func(tx *store.Tx) error {
		row, err := r.objectRow(tx, p.Tenant, objectID)
		if err != nil {
			return err
		}
		class := r.pk.Class(row.Str("class"))
		if class == nil || !p.CanOn(auth.PermRead, row.Str("class")) {
			return fmt.Errorf("%s may not read %s records", p.Acting, row.Str("class"))
		}
		if err := r.checkScope(tx, p, class, objectID); err != nil {
			return err
		}
		where := "object_id = " + store.Lit(objectID)
		limit := ""
		size := 0
		if filter != nil {
			out.History = []HistoryEntry{}
			size = min(clampLimit(filter.Limit), 100)
			switch {
			case filter.Version != 0:
				where += " AND version <= " + store.Lit(filter.Version)
				size = 1
			case filter.Before != 0:
				where += " AND version < " + store.Lit(filter.Before)
			}
			// One predecessor supplies the last visible diff.
			limit = fmt.Sprintf(" LIMIT %d", size+1)
		}
		versions, err := tx.Query("SELECT * FROM `record_versions` WHERE " + where + " ORDER BY version DESC" + limit)
		if err != nil {
			return err
		}
		if filter != nil && filter.Version != 0 && (len(versions) == 0 || versions[0].Uint("version") != filter.Version) {
			return nil
		}
		var previous *model.RecordVersion
		last := len(versions) - 1
		if size > 0 && len(versions) > size {
			previous, err = r.readVersion(tx, p, class, versions[last])
			if err != nil {
				return err
			}
			last--
			if filter.Version == 0 {
				out.NextBefore = versions[last].Uint("version")
			}
		}
		entries := make([]HistoryEntry, 0, last+1)
		for i := last; i >= 0; i-- {
			v, err := r.readVersion(tx, p, class, versions[i])
			if err != nil {
				return err
			}
			entry := HistoryEntry{Version: v}
			if previous != nil {
				entry.Diff = diffPayloads(previous, v)
				if filter != nil {
					entry.OlderVersion = previous.Version
				}
			}
			if txn, err := r.transactionByID(tx, v.TxID); err == nil && txn != nil {
				entry.Transaction = txn
			}
			entries = append(entries, entry)
			previous = v
		}
		txns := make([]*model.Transaction, 0, len(entries))
		for _, e := range entries {
			txns = append(txns, e.Transaction)
		}
		served, err := r.servedWrites(tx, p, txns)
		if err != nil {
			return err
		}
		for i := range entries {
			entries[i].Transaction = served[i]
		}
		actors, err := r.actorsIn(tx, p, txns)
		if err != nil {
			return err
		}
		proposers, err := r.proposerActorsIn(tx, p, txns)
		if err != nil {
			return err
		}
		for i := range entries {
			if entries[i].Transaction != nil {
				entries[i].Actor = actors[entries[i].Transaction.TxID]
				entries[i].ProposerActor = proposers[entries[i].Transaction.TxID]
			}
		}
		for i := len(entries) - 1; i >= 0; i-- {
			out.History = append(out.History, entries[i])
		}
		out.Count = len(out.History)
		return nil
	})
	return out, err
}

// diffPayloads reports what one version changed against the previous
// one. Redacted and erased fields are compared as absent rather than as
// values, so a diff never leaks what a reader is not cleared to see.
func diffPayloads(before, after *model.RecordVersion) map[string][2]any {
	diff := map[string][2]any{}
	seen := map[string]bool{}
	for k, v := range after.Payload {
		seen[k] = true
		if old, ok := before.Payload[k]; !ok || fmt.Sprint(old) != fmt.Sprint(v) {
			diff[k] = [2]any{before.Payload[k], v}
		}
	}
	for k, v := range before.Payload {
		if !seen[k] {
			diff[k] = [2]any{v, nil}
		}
	}
	if before.Status != after.Status {
		diff["(status)"] = [2]any{before.Status, after.Status}
	}
	return diff
}

// -- the transaction log ---------------------------------------------------

// LogFilter constrains the git-log view.
type LogFilter struct {
	Tenant   string
	Class    string
	ObjectID string
	Author   string
	Role     string
	Kind     string
	Roles    []string
	Kinds    []string
	At       uint64
	Before   uint64
	RefType  string
	Target   string
	From     int64
	To       int64
	Limit    int
	Offset   int
}

// Log returns the transaction log, newest first.
func (r *Register) Log(p *auth.Principal, f LogFilter) ([]*model.Transaction, error) {
	if !p.Can(auth.PermExplorer) {
		return nil, fmt.Errorf("%s may not read the transaction log", p.Acting)
	}
	columns := "t.*"
	if f.RefType != "" || f.Target != "" {
		columns = "DISTINCT t.*"
	}
	stmt := fmt.Sprintf("SELECT %s%s ORDER BY t.seq DESC LIMIT %d OFFSET %d", columns,
		logSelection(p, f), clampLimit(f.Limit), max(f.Offset, 0))
	rows, err := r.st.Query(stmt)
	if err != nil {
		return nil, err
	}
	out := make([]*model.Transaction, 0, len(rows))
	for _, row := range rows {
		txn, err := decodeTransaction(row)
		if err != nil {
			return nil, err
		}
		out = append(out, txn)
	}
	var served []*model.Transaction
	err = r.st.Do(func(tx *store.Tx) error {
		var err error
		served, err = r.servedWrites(tx, p, out)
		return err
	})
	return served, err
}

func logSelection(p *auth.Principal, f LogFilter) string {
	clauses := []string{"t.tenant = " + store.Lit(p.Tenant)}
	if f.Class != "" {
		clauses = append(clauses, "t.class = "+store.Lit(f.Class))
	}
	if f.ObjectID != "" {
		clauses = append(clauses, "t.object_id = "+store.Lit(f.ObjectID))
	}
	if f.Author != "" {
		clauses = append(clauses, "t.author_sub = "+store.Lit(f.Author))
	}
	if f.Role != "" {
		clauses = append(clauses, "t.author_role = "+store.Lit(f.Role))
	}
	if f.Kind != "" {
		clauses = append(clauses, "t.kind = "+store.Lit(f.Kind))
	}
	if f.From > 0 {
		clauses = append(clauses, "t.created_at >= "+store.Lit(f.From))
	}
	if f.To > 0 {
		clauses = append(clauses, "t.created_at <= "+store.Lit(f.To))
	}
	from := "`transactions` AS t"
	if f.RefType != "" || f.Target != "" {
		from += " JOIN `tx_refs` AS r ON r.txid = t.txid"
		if f.RefType != "" {
			clauses = append(clauses, "r.ref_type = "+store.Lit(f.RefType))
		}
		if f.Target != "" {
			clauses = append(clauses, "r.target = "+store.Lit(f.Target))
		}
	}
	clauses = appendIn(clauses, "t.author_role", f.Roles)
	clauses = appendIn(clauses, "t.kind", f.Kinds)
	if f.At > 0 {
		clauses = append(clauses, fmt.Sprintf("t.seq <= %d", f.At))
	}
	if f.Before > 0 {
		clauses = append(clauses, fmt.Sprintf("t.seq < %d", f.Before))
	}
	return " FROM " + from + " WHERE " + strings.Join(clauses, " AND ")
}

type LogPage struct {
	Transactions []*model.Transaction `json:"transactions"`
	Count        int                  `json:"count"`
	Total        int                  `json:"total"`
	// TotalCapped says the selection holds more than Total.
	TotalCapped bool   `json:"total_capped,omitempty"`
	At          uint64 `json:"at"`
	NextBefore  uint64 `json:"next_before,omitempty"`
}

// ListLogPage fixes the upper sequence for the life of a filtered listing.
func (r *Register) ListLogPage(p *auth.Principal, f LogFilter) (LogPage, error) {
	page := LogPage{Transactions: []*model.Transaction{}}
	if !p.Can(auth.PermExplorer) {
		return page, fmt.Errorf("%s may not read the transaction log", p.Acting)
	}
	if f.At == 0 {
		rows, err := r.st.Query("SELECT seq FROM `transactions` WHERE tenant = " + store.Lit(p.Tenant) + " ORDER BY seq DESC LIMIT 1")
		if err != nil || len(rows) == 0 {
			return page, err
		}
		f.At = rows[0].Uint("seq")
	}
	page.At = f.At
	countFilter := f
	countFilter.Before = 0
	where := logSelection(p, countFilter)
	// Counted only as far as the cap: the log of a whole tenant is never
	// read to give a number.
	counts, err := r.st.Query(fmt.Sprintf("SELECT COUNT(*) AS n FROM (SELECT DISTINCT t.seq%s LIMIT %d) AS c", where, listCap+1))
	if err != nil {
		return page, err
	}
	page.Total = int(counts[0].Int("n"))
	if page.Total > listCap {
		page.Total, page.TotalCapped = listCap, true
	}
	entries, err := r.Log(p, f)
	if err != nil {
		return page, err
	}
	if len(entries) == clampLimit(f.Limit) {
		last := entries[len(entries)-1].Seq
		f.Before, f.Offset, f.Limit = last, 0, 1
		tail, err := r.st.Query("SELECT t.seq" + logSelection(p, f) + " ORDER BY t.seq DESC LIMIT 1")
		if err != nil {
			return page, err
		}
		if len(tail) != 0 {
			page.NextBefore = last
		}
	}
	if len(entries) != 0 {
		page.Transactions = entries
		page.Count = len(entries)
	}
	return page, nil
}

// TransactionDetail is one transaction with its typed references.
type TransactionDetail struct {
	*model.Transaction
	Refs []model.Ref `json:"refs"`
	// Actor is who made the change, for a role that sees actors.
	Actor *Actor `json:"actor,omitempty"`
}

// Transaction returns one transaction in full.
func (r *Register) Transaction(p *auth.Principal, txid string) (*TransactionDetail, error) {
	if !p.Can(auth.PermExplorer) {
		return nil, fmt.Errorf("%s may not read the transaction log", p.Acting)
	}
	var out *TransactionDetail
	err := r.st.Do(func(tx *store.Tx) error {
		txn, err := r.transactionByID(tx, txid)
		if err != nil {
			return err
		}
		if txn == nil || txn.Envelope.Tenant != p.Tenant {
			return fmt.Errorf("no transaction %s", txid)
		}
		rows, err := tx.Query("SELECT ref_type, target FROM `tx_refs` WHERE txid = " + store.Lit(txid) + " ORDER BY idx")
		if err != nil {
			return err
		}
		served, err := r.servedWrites(tx, p, []*model.Transaction{txn})
		if err != nil {
			return err
		}
		detail := &TransactionDetail{Transaction: served[0]}
		for _, row := range rows {
			detail.Refs = append(detail.Refs, model.Ref{Type: row.Str("ref_type"), Target: row.Str("target")})
		}
		actors, err := r.actorsIn(tx, p, []*model.Transaction{txn})
		if err != nil {
			return err
		}
		detail.Actor = actors[txid]
		out = detail
		return nil
	})
	return out, err
}

// -- saved queries ---------------------------------------------------------

// RunQuery runs one of the pack's declared queries.
func (r *Register) RunQuery(p *auth.Principal, name string, params map[string]string) ([]store.Row, error) {
	q := r.pk.Query(name)
	if q == nil {
		return nil, fmt.Errorf("no query named %q", name)
	}
	if len(q.Roles) > 0 && !containsString(q.Roles, p.Acting) {
		return nil, fmt.Errorf("%s may not run the %s query", p.Acting, name)
	}
	if len(q.Roles) == 0 && !p.CanOn(auth.PermRead, "*") {
		return nil, fmt.Errorf("%s may not run queries", p.Acting)
	}
	ctx := &tmplContext{values: map[string]any{"tenant": p.Tenant}}
	for _, param := range q.Params {
		raw, ok := params[param.Name]
		if !ok || raw == "" {
			if param.Required {
				return nil, fmt.Errorf("%s requires %s", name, orDefault(param.Title, param.Name))
			}
			raw = param.Default
		}
		value, err := coerceParam(param, raw)
		if err != nil {
			return nil, err
		}
		ctx.set("param."+param.Name, value)
	}
	return r.st.Query(renderSQL(q.SQL, ctx))
}

func coerceParam(param pack.QueryParam, raw string) (any, error) {
	switch param.Type {
	case "integer":
		n, err := strconv.ParseInt(raw, 10, 64)
		if err != nil {
			return nil, fmt.Errorf("%s must be a whole number", orDefault(param.Title, param.Name))
		}
		return n, nil
	case "number":
		f, err := strconv.ParseFloat(raw, 64)
		if err != nil {
			return nil, fmt.Errorf("%s must be a number", orDefault(param.Title, param.Name))
		}
		return f, nil
	default:
		return raw, nil
	}
}

// -- verified reads --------------------------------------------------------

// evidence returns a row together with the proof that it is part of the
// register's authenticated state, signed, and anchored to the latest
// checkpoint. This is the artefact a court can be handed: it verifies
// with nothing but the bundle, the register's public key, and a
// checkpoint the holder already had.
//
// It checks only the proofs permission: its callers check that the caller
// may read what is proved, as a read would. A bundle carries the row as
// stored, so personal data in it is sealed, never in the clear.
func (r *Register) evidence(p *auth.Principal, table string, pk []any, statement string) (*model.EvidenceBundle, error) {
	if !p.Can(auth.PermProofs) {
		return nil, fmt.Errorf("%s may not fetch proofs", p.Acting)
	}
	var out *model.EvidenceBundle
	err := r.st.Do(func(tx *store.Tx) error {
		// Anchor first. Issuing a checkpoint moves no version, so after
		// this the state the row is read at is exactly the state the
		// checkpoint attests, and the bundle can be verified end to end
		// without asking the register for anything else.
		anchor, err := r.anchorCurrentState(tx)
		if err != nil {
			return err
		}
		verified, err := tx.SQL().VerifiedGet(table, pk...)
		if err != nil {
			return err
		}
		path, proof, err := tx.Prove(verified.Key)
		if err != nil {
			return err
		}
		root, version := tx.Root()
		bundle := &model.EvidenceBundle{
			Register: r.opts.Name, Statement: statement, Table: table, PrimaryKey: pk,
			Present:   verified.Row != nil,
			LedgerKey: hex.EncodeToString(verified.Key),
			Path:      hex.EncodeToString(path[:]),
			Proof:     hex.EncodeToString(proof.Encode()),
			Root:      root, Version: version, IssuedAt: r.now(),
		}
		if verified.Value != nil {
			bundle.LedgerValue = hex.EncodeToString(verified.Value)
		}
		if verified.Row != nil {
			bundle.Row = map[string]any{}
			for i, col := range tableColumns(table, len(verified.Row)) {
				bundle.Row[col] = verified.Row[i]
			}
		}
		bundle.Checkpoint = anchor
		if err := checkpoint.SignBundle(r.mat.Signer, r.mat.KeyID, bundle); err != nil {
			return err
		}
		out = bundle
		return nil
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// RecordEvidence proves one record version, to a caller who may read the
// record: its class, and the record within their scope.
func (r *Register) RecordEvidence(p *auth.Principal, objectID string, version uint64) (*model.EvidenceBundle, error) {
	if err := r.st.Do(func(tx *store.Tx) error {
		row, err := r.objectRow(tx, p.Tenant, objectID)
		if err != nil {
			return err
		}
		class := r.pk.Class(row.Str("class"))
		if class == nil || !p.CanOn(auth.PermRead, row.Str("class")) {
			return fmt.Errorf("%s may not read %s records", p.Acting, row.Str("class"))
		}
		return r.checkScope(tx, p, class, objectID)
	}); err != nil {
		return nil, err
	}
	return r.evidence(p, "record_versions", []any{objectID, version},
		fmt.Sprintf("version %d of record %s", version, objectID))
}

// NaturalKeyEvidence proves that a natural key is, or is not,
// registered. An absence proof is the answer to "this vehicle was never
// registered here", and it is a proof rather than a silence. The caller
// must be able to read the class, and, when the key is registered, the
// record within their scope.
func (r *Register) NaturalKeyEvidence(p *auth.Principal, class, naturalKey string) (*model.EvidenceBundle, error) {
	c := r.pk.Class(class)
	if c == nil {
		return nil, fmt.Errorf("no class named %q", class)
	}
	if c.NaturalKey == "" {
		return nil, fmt.Errorf("%s records have no natural key", class)
	}
	if !p.CanOn(auth.PermRead, c.Name) {
		return nil, fmt.Errorf("%s may not read %s records", p.Acting, c.Name)
	}
	if err := r.st.Do(func(tx *store.Tx) error {
		row, err := tx.QueryOne("SELECT id FROM `objects` WHERE tenant = " + store.Lit(p.Tenant) +
			" AND class = " + store.Lit(c.Name) + " AND natural_key = " + store.Lit(naturalKey))
		if err != nil || row == nil {
			return err
		}
		return r.checkScope(tx, p, c, row.Str("id"))
	}); err != nil {
		return nil, err
	}
	return r.evidence(p, "natural_keys", []any{p.Tenant, class, naturalKey},
		fmt.Sprintf("whether %s %q is registered", c.NaturalKey, naturalKey))
}

// tableColumns names the columns of the register's tables in schema
// order, for rendering a verified row. Rows come back from the SQL
// layer as positional values.
func tableColumns(table string, n int) []string {
	if cols, ok := verifiedColumns[table]; ok && len(cols) == n {
		return cols
	}
	out := make([]string, n)
	for i := range out {
		out[i] = fmt.Sprintf("column_%d", i)
	}
	return out
}

var verifiedColumns = map[string][]string{
	"record_versions": {"object_id", "version", "txid", "schema_id", "created_at", "status",
		"payload_hash", "payload", "enc_scope", "pruned", "prune_policy"},
	"natural_keys": {"tenant", "class", "natural_key", "object_id", "updated_at"},
	"objects": {"id", "tenant", "class", "natural_key", "head_version", "status",
		"created_at", "updated_at", "created_tx", "updated_tx", "erased"},
}

func escapeLike(s string) string {
	r := strings.NewReplacer("%", "", "_", "")
	return r.Replace(s)
}

func clampLimit(n int) int {
	if n <= 0 {
		return 50
	}
	if n > 500 {
		return 500
	}
	return n
}
