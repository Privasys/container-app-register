// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE.

package register

import (
	"fmt"
	"strings"

	"github.com/Privasys/container-app-register/internal/auth"
	"github.com/Privasys/container-app-register/internal/store"
)

// ProjectionLink follows a natural-key reference from a summary or a
// previously resolved link. Values are restricted to readable projections.
type ProjectionLink struct {
	Alias string
	Field string
	Class string
}

func ParseProjectionLinks(specs []string) ([]ProjectionLink, error) {
	if len(specs) > 4 {
		return nil, fmt.Errorf("at most four projection links are supported")
	}
	links := make([]ProjectionLink, 0, len(specs))
	seen := map[string]bool{}
	for _, spec := range specs {
		parts := strings.Split(spec, ":")
		if len(parts) != 3 || parts[0] == "" || parts[1] == "" || parts[2] == "" || seen[parts[0]] {
			return nil, fmt.Errorf("invalid projection link %q; use alias:field:class", spec)
		}
		seen[parts[0]] = true
		links = append(links, ProjectionLink{Alias: parts[0], Field: parts[1], Class: parts[2]})
	}
	return links, nil
}

type projectionCache map[[2]string]map[string]any

func (r *Register) projectionLinks(tx *store.Tx, p *auth.Principal, links []ProjectionLink,
	primary, fallback map[string]any, cache projectionCache) (map[string]map[string]any, error) {
	out := map[string]map[string]any{}
	for _, link := range links {
		value := primary[link.Field]
		if value == nil {
			value = fallback[link.Field]
		}
		if alias, field, nested := strings.Cut(link.Field, "."); nested {
			value = out[alias][field]
		}
		key, _ := unwrap(value).(string)
		class := r.pk.Class(link.Class)
		if key == "" || class == nil || !p.CanOn(auth.PermRead, link.Class) {
			continue
		}
		index := [2]string{link.Class, key}
		result, cached := cache[index]
		if !cached {
			row, err := tx.QueryOne("SELECT id FROM objects WHERE tenant = " + store.Lit(p.Tenant) +
				" AND class = " + store.Lit(link.Class) + " AND natural_key = " + store.Lit(key) + " AND erased = false")
			if err != nil {
				return nil, err
			}
			if row != nil {
				result, err = r.readProjection(tx, p, link.Class, row.Str("id"))
				if err != nil {
					return nil, err
				}
			}
			cache[index] = result
		}
		if result != nil {
			out[link.Alias] = result
		}
	}
	return out, nil
}

func (r *Register) LinkObjectSummaries(p *auth.Principal, list []ObjectSummary, links []ProjectionLink) error {
	if len(list) == 0 || len(links) == 0 {
		return nil
	}
	return r.st.Do(func(tx *store.Tx) error {
		cache := projectionCache{}
		for i := range list {
			var err error
			list[i].Links, err = r.projectionLinks(tx, p, links, list[i].Projection, nil, cache)
			if err != nil {
				return err
			}
		}
		return nil
	})
}
