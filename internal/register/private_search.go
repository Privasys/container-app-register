// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE.

package register

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/Privasys/container-app-register/internal/auth"
	"github.com/Privasys/container-app-register/internal/pack"
	"github.com/Privasys/container-app-register/internal/store"
)

type PrivateSearchFilter struct {
	Class  string `json:"class"`
	Text   string `json:"text"`
	Status string `json:"status,omitempty"`
	After  string `json:"after,omitempty"`
	Limit  int    `json:"limit,omitempty"`
}

type PrivateSearchHit struct {
	ObjectSummary
	Match string `json:"private_match"`
}

type PrivateSearchPage struct {
	Records   []PrivateSearchHit `json:"records"`
	NextAfter string             `json:"next_after,omitempty"`
}

func (r *Register) canSearchPrivate(p *auth.Principal, class *pack.Class) bool {
	role := r.pk.Model().Role(p.Acting)
	return class.PrivateSearch != "" && role != nil && role.PII && p.PII &&
		(slices.Contains(role.Permissions, auth.PermRead) || slices.Contains(role.Permissions, auth.PermRead+":*") ||
			slices.Contains(role.Permissions, auth.PermRead+":"+class.Name))
}

func (r *Register) PrivateSearchClasses(p *auth.Principal) []string {
	classes := []string{}
	for _, class := range r.pk.Classes {
		if r.canSearchPrivate(p, class) {
			classes = append(classes, class.Name)
		}
	}
	return classes
}

func (r *Register) SearchPrivate(ctx context.Context, p *auth.Principal, f PrivateSearchFilter) (PrivateSearchPage, error) {
	class := r.pk.Class(f.Class)
	if class == nil || !r.canSearchPrivate(p, class) {
		return PrivateSearchPage{}, fmt.Errorf("the acting role may not search private fields of this class")
	}
	term := normalisePrivateText(f.Text)
	if n := utf8.RuneCountInString(term); n < 2 || n > 200 {
		return PrivateSearchPage{}, fmt.Errorf("search text must have between 2 and 200 characters")
	}
	if f.Status != "" && !slices.Contains(class.Statuses, f.Status) {
		return PrivateSearchPage{}, fmt.Errorf("invalid record status")
	}
	if len(f.After) > 128 {
		return PrivateSearchPage{}, fmt.Errorf("invalid search cursor")
	}
	const scanLimit = 100
	limit := min(clampLimit(f.Limit), 50)
	page := PrivateSearchPage{Records: []PrivateSearchHit{}}
	err := r.st.Do(func(tx *store.Tx) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		clauses := []string{"o.tenant = " + store.Lit(p.Tenant), "o.class = " + store.Lit(class.Name)}
		from := "`objects` AS o"
		scope, err := r.scopeClause(tx, p, class)
		if err != nil {
			return err
		}
		if scope != "" {
			clauses = append(clauses, scope)
			if strings.Contains(scope, "q.") {
				from += " JOIN " + store.Ident(class.QueryTable()) + " AS q ON q.object_id = o.id AND q.tenant = o.tenant"
			}
		}
		if f.Status != "" {
			clauses = append(clauses, "o.status = "+store.Lit(f.Status))
		}
		if f.After != "" {
			clauses = append(clauses, "o.id > "+store.Lit(f.After))
		}
		rows, err := tx.Query(fmt.Sprintf("SELECT o.* FROM %s WHERE %s ORDER BY o.id LIMIT %d",
			from, strings.Join(clauses, " AND "), scanLimit+1))
		if err != nil {
			return err
		}
		for i, row := range rows {
			if err := ctx.Err(); err != nil {
				return err
			}
			if i == scanLimit || len(page.Records) == limit {
				page.NextAfter = rows[i-1].Str("id")
				break
			}
			object := decodeObject(row)
			version, err := r.versionAt(tx, p, class, object.ID, object.HeadVersion)
			if err != nil {
				return err
			}
			ok, err := r.inScope(tx, p, class, version.Payload)
			if err != nil {
				return err
			}
			if !ok {
				continue
			}
			name, _ := version.Payload[class.PrivateSearch].(string)
			if !strings.Contains(normalisePrivateText(name), term) {
				continue
			}
			projection, err := r.readProjection(tx, p, class.Name, object.ID)
			if err != nil {
				return err
			}
			page.Records = append(page.Records, PrivateSearchHit{
				ObjectSummary: ObjectSummary{Object: object, Projection: projection},
				Match:         name,
			})
		}
		return nil
	})
	return page, err
}

func normalisePrivateText(text string) string {
	return strings.ToLower(strings.Join(strings.Fields(text), " "))
}
