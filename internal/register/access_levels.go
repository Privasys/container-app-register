// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE.

package register

import (
	"fmt"
	"slices"
	"strings"

	"github.com/Privasys/container-app-register/internal/auth"
	"github.com/Privasys/container-app-register/internal/model"
	"github.com/Privasys/container-app-register/internal/store"
)

// Access levels narrow what a person may do with the roles they hold
// through their organisation: "Read only", "Read and write". The pack
// declares them; an organisation's administrators give them. A level only
// ever takes away, and only from roles the person holds through the
// organisation: a role granted to them in person or given by an
// appointment is theirs whatever their level. An administrator does
// whatever their level, so an organisation is never left without someone
// able to act for it, and a person with no level keeps everything, as
// before levels existed.

// levelIn is the level a person holds in an organisation, or "".
func (r *Register) levelIn(tx *store.Tx, tenant, sub, organisation string) (string, error) {
	row, err := tx.QueryOne("SELECT level FROM `affiliation_levels` WHERE tenant = " + store.Lit(tenant) +
		" AND sub = " + store.Lit(sub) + " AND organisation = " + store.Lit(organisation))
	if err != nil || row == nil {
		return "", err
	}
	return row.Str("level"), nil
}

// FillIdentity puts on an identity what the register itself holds about the
// person: the roles it granted them and, when their level narrows some of
// those, the level and what it withholds from which roles. It takes no
// principal: it is how a principal comes to exist.
func (r *Register) FillIdentity(tenant string, id *auth.Identity) error {
	return r.st.Do(func(tx *store.Tx) error {
		roles, err := r.rolesOf(tx, tenant, id.Sub)
		if err != nil {
			return err
		}
		id.Granted = roles
		return r.narrowingIn(tx, tenant, id)
	})
}

// narrowingIn puts on an identity the person's level, its title, its deny
// list, and the roles it narrows: those the level names (or all) that the
// person holds through their organisation and in no other way. A level
// the pack no longer declares fails closed: it takes away every verb of
// those roles and every act, until an administrator gives another level.
func (r *Register) narrowingIn(tx *store.Tx, tenant string, id *auth.Identity) error {
	affs, err := r.affiliationsIn(tx, tenant, id.Sub)
	if err != nil {
		return err
	}
	var own map[string]bool
	for _, a := range affs {
		if a.Admin || a.Level == "" {
			continue
		}
		level := r.pk.Level(a.Level)
		if level != nil && len(level.Deny) == 0 {
			continue
		}
		if own == nil {
			if own, err = r.rolesHeldOtherwise(tx, tenant, id.Sub); err != nil {
				return err
			}
		}
		var from []string
		for _, role := range a.Roles {
			if (level == nil || level.Narrows(role)) && !own[role] {
				from = append(from, role)
			}
		}
		if len(from) == 0 {
			continue
		}
		id.Level, id.LevelTitle, id.WithheldFrom = a.Level, a.Level, from
		if level == nil {
			id.Withheld = r.everyVerbOf(from)
		} else {
			id.LevelTitle, id.Withheld = level.Title, slices.Clone(level.Deny)
		}
		return nil
	}
	return nil
}

// everyVerbOf is a deny list that takes away all that roles give, and
// every act a level can take away.
func (r *Register) everyVerbOf(roles []string) []string {
	out := slices.Clone(auth.DenyWords)
	for _, role := range roles {
		spec := r.pk.Model().Role(role)
		if spec == nil {
			continue
		}
		for _, perm := range spec.Permissions {
			verb, _, _ := strings.Cut(perm, ":")
			if !slices.Contains(out, verb) {
				out = append(out, verb)
			}
		}
	}
	return out
}

// rolesHeldOtherwise are the roles a person holds in person or by a
// current appointment, which no level narrows.
func (r *Register) rolesHeldOtherwise(tx *store.Tx, tenant, sub string) (map[string]bool, error) {
	rows, err := tx.Query("SELECT role FROM `members` WHERE tenant = " + store.Lit(tenant) + " AND sub = " + store.Lit(sub))
	if err != nil {
		return nil, err
	}
	out := map[string]bool{}
	for _, row := range rows {
		out[row.Str("role")] = true
	}
	held, err := r.holdings(tx, tenant, sub)
	if err != nil {
		return nil, err
	}
	for _, h := range held {
		out[h.Role] = true
	}
	return out, nil
}

// checkLevel refuses a level the pack does not declare, or one that would
// narrow none of the roles the organisation holds.
func (r *Register) checkLevel(tx *store.Tx, tenant, organisation, name string) error {
	level := r.pk.Level(name)
	if level == nil {
		return fmt.Errorf("%q is not an access level of this register", name)
	}
	held, err := r.organisationRolesIn(tx, tenant, organisation)
	if err != nil {
		return err
	}
	if len(held) > 0 && !slices.ContainsFunc(held, level.Narrows) {
		return fmt.Errorf("access level %s does not apply to organisation %s: it narrows none of its roles", name, organisation)
	}
	return nil
}

// levelApplies says whether a level narrows a role the organisation holds.
func (r *Register) levelApplies(tx *store.Tx, tenant, organisation, name string) (bool, error) {
	level := r.pk.Level(name)
	if level == nil {
		return false, nil
	}
	held, err := r.organisationRolesIn(tx, tenant, organisation)
	if err != nil {
		return false, err
	}
	return slices.ContainsFunc(held, level.Narrows), nil
}

// SetOrganisationLevel gives a person of an organisation an access level,
// or takes theirs away with "". Its administrators and whoever manages the
// register's members may, saying why if they wish. The level holds while
// the person is not an administrator.
func (r *Register) SetOrganisationLevel(p *auth.Principal, organisation, sub, level, reason string) (*model.Transaction, error) {
	reason, err := oneLineReason(reason)
	if err != nil {
		return nil, err
	}
	var txn *model.Transaction
	err = r.st.Do(func(tx *store.Tx) error {
		if err := r.mayAdminister(tx, p, organisation); err != nil {
			return err
		}
		belongs, _, err := r.affiliationIn(tx, p.Tenant, sub, organisation)
		if err != nil {
			return err
		}
		if !belongs {
			return fmt.Errorf("no such person in organisation %s", organisation)
		}
		if level != "" {
			if err := r.checkLevel(tx, p.Tenant, organisation, level); err != nil {
				return err
			}
		}
		current, err := r.levelIn(tx, p.Tenant, sub, organisation)
		if err != nil {
			return err
		}
		if current == level {
			return nil
		}
		at := r.now()
		key := map[string]any{"tenant": p.Tenant, "sub": sub, "organisation": organisation}
		op := model.WriteOp{Table: "affiliation_levels", Key: key, Delete: true}
		summary := fmt.Sprintf("No access level: %s in organisation %s", clip(sub, 16), organisation)
		if level != "" {
			op = model.WriteOp{Table: "affiliation_levels", Key: key,
				Values: map[string]any{"level": level, "since": at, "txid": model.TxIDPlaceholder}}
			summary = fmt.Sprintf("%s: %s in organisation %s", r.pk.Level(level).Title, clip(sub, 16), organisation)
		}
		txn, err = r.commit(tx, model.Envelope{
			Kind: model.KindAffiliationLevel, Tenant: p.Tenant, Author: principalAuthor(p), Timestamp: at,
			Message: composeMessage(clip(summary, model.MaxSummary), reason),
			Refs:    organisationRefs(organisation),
		}, []model.WriteOp{op})
		return err
	})
	return txn, err
}
