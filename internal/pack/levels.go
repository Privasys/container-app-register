// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE.

package pack

import (
	"fmt"
	"regexp"
	"slices"
	"strings"

	"github.com/Privasys/container-app-register/internal/auth"
)

// Level is an access level within an organisation: "Read only", say. It
// only ever takes away: Deny lists the permissions it removes from the
// roles a person holds through their organisation, and the words in
// auth.DenyWords remove acts no permission gates ("invite", "accept"…).
// Roles held in person or by appointment are not narrowed.
type Level struct {
	Name  string `json:"name"`
	Title string `json:"title"`
	// OrganisationRoles are the roles the level narrows; empty, every role
	// a person holds through their organisation.
	OrganisationRoles []string `json:"organisation_roles,omitempty"`
	Deny              []string `json:"deny"`
}

// Narrows says whether the level applies to a role held through an
// organisation.
func (l *Level) Narrows(role string) bool {
	return len(l.OrganisationRoles) == 0 || slices.Contains(l.OrganisationRoles, role)
}

var levelName = regexp.MustCompile(`^[a-z][a-z0-9_]{0,63}$`)

func (p *Pack) validateLevels() error {
	if p.Organisations == nil {
		return nil
	}
	seen := map[string]bool{}
	verbs := map[string]bool{}
	for _, spec := range p.model.Roles() {
		for _, perm := range spec.Permissions {
			verb, _, _ := strings.Cut(perm, ":")
			verbs[verb] = true
		}
	}
	for i := range p.Organisations.Levels {
		l := &p.Organisations.Levels[i]
		if !levelName.MatchString(l.Name) {
			return fmt.Errorf("level %d: %q is not a level name (lower case letters, digits and _)", i, l.Name)
		}
		if seen[l.Name] {
			return fmt.Errorf("level %s is declared twice", l.Name)
		}
		seen[l.Name] = true
		if strings.TrimSpace(l.Title) == "" {
			return fmt.Errorf("level %s has no title", l.Name)
		}
		narrowed := l.OrganisationRoles
		for _, role := range narrowed {
			spec := p.model.Role(role)
			if spec == nil {
				return fmt.Errorf("level %s narrows unknown role %q", l.Name, role)
			}
			if spec.Held != "organisation" && spec.Held != "either" {
				return fmt.Errorf("level %s narrows %s, which is not held through an organisation", l.Name, role)
			}
		}
		if len(narrowed) == 0 {
			for _, spec := range p.model.Roles() {
				if spec.Held == "organisation" || spec.Held == "either" {
					narrowed = append(narrowed, spec.Name)
				}
			}
		}
		for _, d := range l.Deny {
			if d == "" || strings.TrimSpace(d) != d {
				return fmt.Errorf("level %s denies %q, which is not a permission", l.Name, d)
			}
			verb, name, scoped := strings.Cut(d, ":")
			// An entry that names no act and no verb a role grants would
			// take nothing away: a misspelt "Read only" would allow all.
			if !slices.Contains(auth.DenyWords, d) && !verbs[verb] {
				return fmt.Errorf("level %s denies %q, which no role grants and is not one of %s", l.Name, d, strings.Join(auth.DenyWords, ", "))
			}
			if !scoped || name == "*" {
				continue
			}
			// A level removes permissions as the roles list them. One that
			// names a single scope cannot narrow a role granting the verb
			// over every scope, so it would quietly take nothing away.
			for _, role := range narrowed {
				perms := p.model.Role(role).Permissions
				if slices.Contains(perms, verb) || slices.Contains(perms, verb+":*") {
					return fmt.Errorf("level %s denies %s, but %s grants %s over every scope: deny the whole verb", l.Name, d, role, verb)
				}
			}
		}
	}
	if d := p.Organisations.DefaultLevel; d != "" && !seen[d] {
		return fmt.Errorf("the default level %q is not a declared level", d)
	}
	return nil
}

// Level returns a declared access level, or nil.
func (p *Pack) Level(name string) *Level {
	if p == nil || p.Organisations == nil || name == "" {
		return nil
	}
	for i := range p.Organisations.Levels {
		if p.Organisations.Levels[i].Name == name {
			return &p.Organisations.Levels[i]
		}
	}
	return nil
}

// Levels lists the declared access levels.
func (p *Pack) Levels() []Level {
	if p == nil || p.Organisations == nil {
		return nil
	}
	return p.Organisations.Levels
}

// DefaultLevel is the level an invitation that names none gives.
func (p *Pack) DefaultLevel() string {
	if p == nil || p.Organisations == nil {
		return ""
	}
	return p.Organisations.DefaultLevel
}
