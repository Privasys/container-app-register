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
	"github.com/Privasys/container-app-register/internal/pack"
	"github.com/Privasys/container-app-register/internal/store"
)

// Affiliation says a person belongs to an organisation, and whether they
// administer it there: invite colleagues and name other administrators.
type Affiliation struct {
	Sub          string `json:"sub"`
	Organisation string `json:"organisation"`
	Admin        bool   `json:"admin"`
	Since        int64  `json:"since"`
	// Level is the access level the person holds there, when one narrows
	// what the organisation's roles give them; it applies only while they
	// are not an administrator.
	Level string `json:"level,omitempty"`
	// Roles are the roles the organisation holds, which its members inherit.
	Roles []string `json:"organisation_roles"`
}

func decodeAffiliation(row store.Row) Affiliation {
	return Affiliation{Sub: row.Str("sub"), Organisation: row.Str("organisation"), Admin: row.Bool("admin"), Since: row.Int("since")}
}

func (r *Register) affiliationsIn(tx *store.Tx, tenant, sub string) ([]Affiliation, error) {
	rows, err := tx.Query("SELECT * FROM `affiliations` WHERE tenant = " + store.Lit(tenant) + " AND sub = " + store.Lit(sub))
	if err != nil {
		return nil, err
	}
	out := make([]Affiliation, 0, len(rows))
	for _, row := range rows {
		a := decodeAffiliation(row)
		if a.Roles, err = r.organisationRolesIn(tx, tenant, a.Organisation); err != nil {
			return nil, err
		}
		if a.Level, err = r.levelIn(tx, tenant, a.Sub, a.Organisation); err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Organisation < out[j].Organisation })
	return out, nil
}

// Affiliations lists the organisations a person belongs to.
func (r *Register) Affiliations(tenant, sub string) ([]Affiliation, error) {
	var out []Affiliation
	err := r.st.Do(func(tx *store.Tx) error {
		var err error
		out, err = r.affiliationsIn(tx, tenant, sub)
		return err
	})
	return out, err
}

func (r *Register) organisationsOf(tx *store.Tx, p *auth.Principal) ([]string, error) {
	affs, err := r.affiliationsIn(tx, p.Tenant, p.Sub)
	if err != nil {
		return nil, err
	}
	keys := make([]string, 0, len(affs))
	for _, a := range affs {
		keys = append(keys, a.Organisation)
	}
	return keys, nil
}

func (r *Register) organisationClass() (*pack.Class, error) {
	if r.pk.Organisations == nil {
		return nil, fmt.Errorf("this register has no organisations")
	}
	return r.pk.Class(r.pk.Organisations.Class), nil
}

// organisationExists says whether an organisation record has this key.
func (r *Register) organisationExists(tx *store.Tx, tenant, key string) (bool, error) {
	class, err := r.organisationClass()
	if err != nil {
		return false, err
	}
	row, err := tx.QueryOne("SELECT id FROM `objects` WHERE tenant = " + store.Lit(tenant) +
		" AND class = " + store.Lit(class.Name) + " AND natural_key = " + store.Lit(key))
	return row != nil, err
}

// OrganisationName is an organisation's legal name, or its key when the
// record has none that can be read.
func (r *Register) OrganisationName(tenant, key string) string {
	name := key
	_ = r.st.Do(func(tx *store.Tx) error {
		name = r.organisationNameIn(tx, tenant, key)
		return nil
	})
	return name
}

func (r *Register) organisationNameIn(tx *store.Tx, tenant, key string) string {
	class, err := r.organisationClass()
	if err != nil {
		return key
	}
	row, err := tx.QueryOne("SELECT id FROM `objects` WHERE tenant = " + store.Lit(tenant) +
		" AND class = " + store.Lit(class.Name) + " AND natural_key = " + store.Lit(key))
	if err != nil || row == nil {
		return key
	}
	head, err := r.headVersion(tx, class, row.Str("id"))
	if err != nil {
		return key
	}
	if n, ok := unwrap(head.Payload["legal_name"]).(string); ok && n != "" {
		return n
	}
	return key
}

// affiliationIn says whether the person belongs to the organisation, and
// whether they administer it.
func (r *Register) affiliationIn(tx *store.Tx, tenant, sub, organisation string) (belongs, admin bool, err error) {
	row, err := tx.QueryOne("SELECT admin FROM `affiliations` WHERE tenant = " + store.Lit(tenant) +
		" AND sub = " + store.Lit(sub) + " AND organisation = " + store.Lit(organisation))
	if err != nil || row == nil {
		return false, false, err
	}
	return true, row.Bool("admin"), nil
}

// isOrganisationAdmin says whether the person administers the organisation.
func (r *Register) isOrganisationAdmin(tx *store.Tx, tenant, sub, organisation string) (bool, error) {
	_, admin, err := r.affiliationIn(tx, tenant, sub, organisation)
	return admin, err
}

func (r *Register) affiliatesIn(tx *store.Tx, tenant, organisation string) ([]Affiliation, error) {
	rows, err := tx.Query("SELECT * FROM `affiliations` WHERE tenant = " + store.Lit(tenant) +
		" AND organisation = " + store.Lit(organisation))
	if err != nil {
		return nil, err
	}
	levels, err := tx.Query("SELECT sub, level FROM `affiliation_levels` WHERE tenant = " + store.Lit(tenant) +
		" AND organisation = " + store.Lit(organisation))
	if err != nil {
		return nil, err
	}
	levelOf := map[string]string{}
	for _, row := range levels {
		levelOf[row.Str("sub")] = row.Str("level")
	}
	out := make([]Affiliation, 0, len(rows))
	for _, row := range rows {
		a := decodeAffiliation(row)
		a.Level = levelOf[a.Sub]
		out = append(out, a)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Since < out[j].Since })
	return out, nil
}

// OrganisationMember is a person of an organisation, with the roles they
// hold in the register.
type OrganisationMember struct {
	Affiliation
	Roles []string `json:"roles"`
	// Display is the person's recorded name.
	Display string `json:"display,omitempty"`
	// Email is the address the person's identity provider asserted, shown
	// only where seesMemberEmails allows.
	Email string `json:"email,omitempty"`
}

// OrganisationMembers lists the people of an organisation, to read. Its
// administrators and whoever manages the register's members see each
// person's roles and name. A colleague who is not an administrator sees
// each person's name and only the roles the organisation gives, not what
// they hold elsewhere. A role with the organisation_members permission sees
// every person's roles, and their names only when it is cleared for
// personal data. Each person's email is shown only where seesMemberEmails
// allows. Changing the people stays with mayAdminister.
func (r *Register) OrganisationMembers(p *auth.Principal, organisation string) ([]OrganisationMember, error) {
	names, err := r.profileNames()
	if err != nil {
		return nil, err
	}
	var out []OrganisationMember
	err = r.st.Do(func(tx *store.Tx) error {
		view, err := r.peopleView(tx, p, organisation)
		if err != nil {
			return err
		}
		affs, err := r.affiliatesIn(tx, p.Tenant, organisation)
		if err != nil {
			return err
		}
		emails, err := r.seesMemberEmails(tx, p, organisation)
		if err != nil {
			return err
		}
		var given []string
		if !view.allRoles {
			if given, err = r.organisationRolesIn(tx, p.Tenant, organisation); err != nil {
				return err
			}
		}
		for _, a := range affs {
			m := OrganisationMember{Affiliation: a, Roles: given}
			if view.allRoles {
				if m.Roles, err = r.rolesOf(tx, p.Tenant, a.Sub); err != nil {
					return err
				}
			}
			if view.names {
				m.Display = names[a.Sub]
			}
			if emails {
				profile, err := r.profileIn(tx, a.Sub)
				if err != nil {
					return err
				}
				m.Email = profile.Email
			}
			out = append(out, m)
		}
		return nil
	})
	return out, err
}

// seesMemberEmails says whether the caller reads the emails of an
// organisation's people: the pack shows them (organisations.member_emails),
// the caller is cleared for personal data, and either administers the
// organisation or holds member_emails. The email is the profile the
// register already holds; erasing the profile removes it here too.
func (r *Register) seesMemberEmails(tx *store.Tx, p *auth.Principal, organisation string) (bool, error) {
	if !r.pk.ShowsMemberEmails() || !p.PII {
		return false, nil
	}
	if p.Can(auth.PermMemberEmails) {
		return true, nil
	}
	return r.isOrganisationAdmin(tx, p.Tenant, p.Sub, organisation)
}

// membersView is what a reader of an organisation's people is shown.
type membersView struct {
	// allRoles shows every role a person holds in the register; without
	// it, only the roles the organisation gives.
	allRoles bool
	// names shows each person's recorded name.
	names bool
}

// peopleView admits whoever may read an organisation's people, and says
// what they see: a person who belongs to it, administrator or not, whoever
// manages the register's members, and a role with the organisation_members
// permission. Reading grants nothing else.
func (r *Register) peopleView(tx *store.Tx, p *auth.Principal, organisation string) (membersView, error) {
	if p.Can(auth.PermMembers) {
		return membersView{allRoles: true, names: true}, nil
	}
	belongs, admin, err := r.affiliationIn(tx, p.Tenant, p.Sub, organisation)
	if err != nil {
		return membersView{}, err
	}
	oversight := p.Can(auth.PermOrganisationMembers)
	switch {
	case admin:
		return membersView{allRoles: true, names: true}, nil
	case belongs:
		return membersView{allRoles: oversight, names: true}, nil
	case oversight:
		return membersView{allRoles: true, names: p.PII}, nil
	}
	return membersView{}, fmt.Errorf("%s may not read the people of organisation %s: it is not theirs", p.Acting, organisation)
}

// namesAdministrators says whether the caller may name an administrator of
// an organisation it does not administer: it holds organisation_admins and
// manages every role the organisation holds, the rule invitesNarrowed
// applies to bringing people in. An organisation that holds no role is no
// one's but its own and the register's members'.
func (r *Register) namesAdministrators(tx *store.Tx, p *auth.Principal, organisation string) (bool, error) {
	if !p.Can(auth.PermOrganisationAdmins) {
		return false, nil
	}
	held, err := r.organisationRolesIn(tx, p.Tenant, organisation)
	if err != nil || len(held) == 0 {
		return false, err
	}
	return !slices.ContainsFunc(held, func(h string) bool { return !p.ManagesRole(h) }), nil
}

func (r *Register) mayAdminister(tx *store.Tx, p *auth.Principal, organisation string) error {
	if p.Can(auth.PermMembers) {
		return nil
	}
	admin, err := r.isOrganisationAdmin(tx, p.Tenant, p.Sub, organisation)
	if err != nil {
		return err
	}
	if !admin {
		return fmt.Errorf("%s may not administer organisation %s", p.Acting, organisation)
	}
	return nil
}

// SetOrganisationAdmin makes a person of the organisation an administrator
// of it, or stops them being one. An organisation keeps at least one. Its
// administrators and whoever manages the register's members may; so may a
// role with organisation_admins that manages every role the organisation
// holds, to name one (not to stand one down), saying why.
func (r *Register) SetOrganisationAdmin(p *auth.Principal, organisation, sub string, admin bool, reason string) (*model.Transaction, error) {
	reason, err := oneLineReason(reason)
	if err != nil {
		return nil, err
	}
	var txn *model.Transaction
	err = r.st.Do(func(tx *store.Tx) error {
		if err := r.mayAdminister(tx, p, organisation); err != nil {
			overseen, oerr := r.namesAdministrators(tx, p, organisation)
			if oerr != nil {
				return oerr
			}
			if !overseen || !admin {
				return err
			}
			if reason == "" {
				return fmt.Errorf("say why you name an administrator of organisation %s: it is not yours to administer", organisation)
			}
		}
		affs, err := r.affiliatesIn(tx, p.Tenant, organisation)
		if err != nil {
			return err
		}
		var target *Affiliation
		admins := 0
		for i := range affs {
			if affs[i].Admin {
				admins++
			}
			if affs[i].Sub == sub {
				target = &affs[i]
			}
		}
		if target == nil {
			return fmt.Errorf("no such person in organisation %s", organisation)
		}
		if target.Admin == admin {
			return nil
		}
		if !admin && admins <= 1 {
			return fmt.Errorf("organisation %s would be left without an administrator: name another one first", organisation)
		}
		at := r.now()
		verb := "Make an administrator of"
		if !admin {
			verb = "Stop someone administering"
		}
		txn, err = r.commit(tx, model.Envelope{
			Kind: model.KindAffiliationAdmin, Tenant: p.Tenant, Author: principalAuthor(p), Timestamp: at,
			Message: composeMessage(clip(fmt.Sprintf("%s organisation %s", verb, organisation), model.MaxSummary), reason),
			Refs:    organisationRefs(organisation),
		}, []model.WriteOp{{
			Table: "affiliations", Key: map[string]any{"tenant": p.Tenant, "sub": sub, "organisation": organisation},
			Values: map[string]any{"admin": admin},
		}})
		return err
	})
	return txn, err
}

// RecordOrganisation records an organisation that no source holds, from
// the details its first invitation gives: one outside the jurisdiction of
// the register's sources, for instance. Whoever manages the members of any
// role may.
func (r *Register) RecordOrganisation(p *auth.Principal, payload map[string]any) (string, *model.Transaction, error) {
	if !p.ManagesSomeRole() {
		return "", nil, fmt.Errorf("%s may not record organisations", p.Acting)
	}
	class, err := r.organisationClass()
	if err != nil {
		return "", nil, err
	}
	if err := class.Compiled().Validate(payload); err != nil {
		return "", nil, fmt.Errorf("the organisation does not match the %s schema: %w", class.Name, err)
	}
	key := fmt.Sprint(payload[class.NaturalKey])
	var (
		objectID string
		txn      *model.Transaction
	)
	err = r.st.Do(func(tx *store.Tx) error {
		at := r.now()
		var ops []model.WriteOp
		w := newWriteCtx(p.Tenant, at)
		w.by = p.Sub
		objectID, ops, err = r.createOps(tx, w, class, payload, "")
		if err != nil {
			return err
		}
		txn, err = r.commit(tx, model.Envelope{
			Kind: model.KindOrganisationRecord, Tenant: p.Tenant, Author: principalAuthor(p), Timestamp: at,
			Message: clip("Record organisation "+key, model.MaxSummary),
		}, ops)
		return err
	})
	return objectID, txn, err
}

// unwrap reads a property's value whether it is stored plain or in a
// value envelope.
func unwrap(v any) any {
	if m, ok := v.(map[string]any); ok {
		if inner, ok := m["value"]; ok {
			return inner
		}
	}
	return v
}

// inScope says whether a record with this payload is within what the
// caller's acting role may see and do in its class.
func (r *Register) inScope(tx *store.Tx, p *auth.Principal, class *pack.Class, payload map[string]any) (bool, error) {
	scopes := r.pk.ScopesFor(class.Name, p.Acting)
	if len(scopes) == 0 {
		return true, nil
	}
	for _, scope := range scopes {
		ok, err := r.inOneScope(tx, p, scope, payload)
		if ok || err != nil {
			return ok, err
		}
	}
	return false, nil
}

func (r *Register) inOneScope(tx *store.Tx, p *auth.Principal, scope *pack.Scope, payload map[string]any) (bool, error) {
	value := fmt.Sprint(unwrap(payload[scope.Property]))
	if scope.Via == "" {
		keys, err := r.scopeKeys(tx, p)
		return slices.Contains(keys, value), err
	}
	links, err := r.viaLinks(tx, p.Tenant, scope, value)
	if err != nil {
		return false, err
	}
	via := r.pk.Class(scope.Via)
	for _, l := range links {
		head, err := r.headVersion(tx, via, l.id)
		if err != nil {
			return false, err
		}
		if ok, err := r.inScope(tx, p, via, head.Payload); ok || err != nil {
			return ok, err
		}
	}
	return false, nil
}

// viaLink is a record of a scope's Via class, with the value it links by:
// its natural key, or its via_property.
type viaLink struct {
	id, value string
}

// viaLinks reads the records of a scope's Via class that may bring a record
// into scope: those linking by value, or every one when value is "". With
// via_current, only those in their class's initial status, not erased.
func (r *Register) viaLinks(tx *store.Tx, tenant string, scope *pack.Scope, value string) ([]viaLink, error) {
	via := r.pk.Class(scope.Via)
	link := "o.natural_key"
	q := "SELECT o.id AS id, o.natural_key AS link FROM `objects` o"
	if scope.ViaProperty != "" {
		link = "q." + store.Ident(scope.ViaColumn(via))
		q = "SELECT o.id AS id, " + link + " AS link FROM `objects` o JOIN " + store.Ident(via.QueryTable()) + " q ON q.object_id = o.id"
	}
	q += " WHERE o.tenant = " + store.Lit(tenant) + " AND o.class = " + store.Lit(via.Name)
	if value != "" {
		q += " AND " + link + " = " + store.Lit(value)
	}
	if scope.ViaCurrent {
		q += " AND o.status = " + store.Lit(via.Initial) + " AND o.erased = false"
	}
	rows, err := tx.Query(q)
	if err != nil {
		return nil, err
	}
	out := make([]viaLink, 0, len(rows))
	for _, row := range rows {
		if v := row.Str("link"); v != "" {
			out = append(out, viaLink{id: row.Str("id"), value: v})
		}
	}
	return out, nil
}

// checkScope refuses a record outside the caller's scope.
func (r *Register) checkScope(tx *store.Tx, p *auth.Principal, class *pack.Class, objectID string) error {
	if len(r.pk.ScopesFor(class.Name, p.Acting)) == 0 {
		return nil
	}
	head, err := r.headVersion(tx, class, objectID)
	if err != nil {
		return err
	}
	ok, err := r.inScope(tx, p, class, head.Payload)
	if err != nil {
		return err
	}
	if !ok {
		return fmt.Errorf("%s may not read this %s: it is not one of their organisation's", p.Acting, strings.ReplaceAll(class.Name, "_", " "))
	}
	return nil
}

// scopeClause is the SQL condition that keeps a listing to the caller's
// scope, empty when the caller's role is not limited in the class.
func (r *Register) scopeClause(tx *store.Tx, p *auth.Principal, class *pack.Class) (string, error) {
	scopes := r.pk.ScopesFor(class.Name, p.Acting)
	if len(scopes) == 0 {
		return "", nil
	}
	var ors []string
	for _, scope := range scopes {
		clause, err := r.oneScopeClause(tx, p, class, scope)
		if err != nil {
			return "", err
		}
		ors = append(ors, clause)
	}
	if len(ors) == 1 {
		return ors[0], nil
	}
	return "(" + strings.Join(ors, " OR ") + ")", nil
}

func (r *Register) oneScopeClause(tx *store.Tx, p *auth.Principal, class *pack.Class, scope *pack.Scope) (string, error) {
	var allowed []string
	if scope.Via == "" {
		keys, err := r.scopeKeys(tx, p)
		if err != nil {
			return "", err
		}
		allowed = keys
	} else {
		via := r.pk.Class(scope.Via)
		links, err := r.viaLinks(tx, p.Tenant, scope, "")
		if err != nil {
			return "", err
		}
		for _, l := range links {
			if slices.Contains(allowed, l.value) {
				continue
			}
			head, err := r.headVersion(tx, via, l.id)
			if err != nil {
				return "", err
			}
			ok, err := r.inScope(tx, p, via, head.Payload)
			if err != nil {
				return "", err
			}
			if ok {
				allowed = append(allowed, l.value)
			}
		}
	}
	if len(allowed) == 0 {
		return "1 = 0", nil
	}
	lits := make([]string, len(allowed))
	for i, a := range allowed {
		lits[i] = store.Lit(a)
	}
	if scope.Property == class.NaturalKey {
		return "o.natural_key IN (" + strings.Join(lits, ", ") + ")", nil
	}
	return "q." + store.Ident(scope.Property) + " IN (" + strings.Join(lits, ", ") + ")", nil
}
