// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE.

package register

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"sort"
	"strings"
	"time"
	"unicode"

	"github.com/Privasys/container-app-register/internal/auth"
	"github.com/Privasys/container-app-register/internal/model"
	"github.com/Privasys/container-app-register/internal/store"
)

// Membership: who holds which role in this register.
//
// A person who signs in with their wallet reaches the register over a
// sealed session, and the subject the register sees for them is its
// own: no other service shares it, and the identity provider attaches
// no roles to it. So the register keeps its own answer to "who may do
// what", and keeps it the way it keeps everything else: a grant is a
// signed transaction with an author and a reason, and so is taking it
// away. Who made someone a registrar is a question the log answers.

// Member is one role held by one subject.
type Member struct {
	Sub       string `json:"sub"`
	Role      string `json:"role"`
	Display   string `json:"display,omitempty"`
	GrantedBy string `json:"granted_by"`
	GrantedAt int64  `json:"granted_at"`
	TxID      string `json:"txid,omitempty"`
	// Appointment names the record that gives the role, for a role held
	// by appointment.
	Appointment *AppointmentRef `json:"appointment,omitempty"`
}

// Invite is a single-use link that grants a role to whoever opens it.
type Invite struct {
	ID        string `json:"id"`
	Role      string `json:"role"`
	Label     string `json:"label,omitempty"`
	CreatedBy string `json:"created_by"`
	CreatedAt int64  `json:"created_at"`
	ExpiresAt int64  `json:"expires_at"`
	UsedBy    string `json:"used_by,omitempty"`
	UsedAt    int64  `json:"used_at,omitempty"`
	// Status is "open", "used", "expired" or "revoked".
	Status string `json:"status"`
	// Organisation is the key of the organisation the person joins, and
	// OrganisationAdmin whether they will administer it.
	Organisation      string `json:"organisation,omitempty"`
	OrganisationAdmin bool   `json:"organisation_admin,omitempty"`
	// Level is the access level the person joins the organisation at.
	Level string `json:"level,omitempty"`
	// AppointmentClass and Appointment name the appointment record the
	// person is bound to, for an invitation to an appointment.
	AppointmentClass string `json:"appointment_class,omitempty"`
	Appointment      string `json:"appointment,omitempty"`
	// Emailed says the invitation was sent by email. To is who it was
	// sent to, shown to those who manage members while it is open; once
	// it is finished the recipient is destroyed and To is absent.
	Emailed bool          `json:"emailed,omitempty"`
	To      *InviteeShown `json:"to,omitempty"`
	// RemindedAt is when the person was last reminded of an emailed
	// invitation, by the hourly pass or by hand; absent when never.
	RemindedAt int64 `json:"reminded_at,omitempty"`
	// IssuedUnder is the role the invitation was issued under; "system"
	// for one the register issued itself.
	IssuedUnder string `json:"issued_under,omitempty"`
	// OrganisationRoles are the roles the organisation holds while the
	// invitation is open: what joining it gives, besides Role.
	OrganisationRoles []string `json:"organisation_roles,omitempty"`
	// UsedByDisplay is the recorded name of the person who used it.
	UsedByDisplay string `json:"used_by_display,omitempty"`
	// CreatedByDisplay is the recorded name of the person who issued it,
	// shown under the rule for UsedByDisplay.
	CreatedByDisplay string `json:"created_by_display,omitempty"`
	// RevokedAt, RevokedBy and RevokedReason say when, by whom and why a
	// withdrawn invitation was withdrawn; RevokedByDisplay names who, under
	// the rule for UsedByDisplay. Absent for one withdrawn before they
	// were kept.
	RevokedAt        int64  `json:"revoked_at,omitempty"`
	RevokedBy        string `json:"revoked_by,omitempty"`
	RevokedReason    string `json:"revoked_reason,omitempty"`
	RevokedByDisplay string `json:"revoked_by_display,omitempty"`
	// Renews is the invitation this one renews, and RenewedBy the one that
	// renews this one.
	Renews    string `json:"renews,omitempty"`
	RenewedBy string `json:"renewed_by,omitempty"`
}

// oneLineReason makes a reason given for an act one line of the transaction's
// body: line breaks and runs of spaces fold into one space, so it cannot add
// lines that read as the register's own, and any other control character is
// refused.
func oneLineReason(reason string) (string, error) {
	reason = strings.Join(strings.Fields(reason), " ")
	if strings.IndexFunc(reason, unicode.IsControl) >= 0 {
		return "", fmt.Errorf("a reason may not contain control characters")
	}
	return reason, nil
}

// MaxRevokeReason is the most a withdrawal's reason may say, in characters.
const MaxRevokeReason = 255

// InviteeShown is who an open emailed invitation is for, as listed: the
// link's secret is never part of it.
type InviteeShown struct {
	Name         string `json:"name,omitempty"`
	Email        string `json:"email"`
	Organisation string `json:"organisation,omitempty"`
}

// Invitation lifetimes.
const (
	DefaultInviteLifetime = 14 * 24 * time.Hour
	MaxInviteLifetime     = 30 * 24 * time.Hour
)

// ErrInvite is the one answer every unusable invitation gets. Telling a
// caller whether a link was wrong, spent or expired tells someone
// guessing links which guesses were close.
var ErrInvite = errors.New("this invitation is not valid: it may have been used, withdrawn, or have expired")

// ErrOneOrganisation refuses an invitation into a second organisation: a
// person belongs to one organisation at a time.
var ErrOneOrganisation = errors.New("one organisation only")

func memberID(tenant, sub, role string) string { return tenant + "|" + sub + "|" + role }

// GrantedRoles lists the roles this register granted to a subject. It
// takes no principal: it is how a principal comes to exist.
//
// A person holds the roles granted to them and every role of each
// organisation they belong to.
func (r *Register) GrantedRoles(tenant, sub string) ([]string, string, error) {
	var roles []string
	err := r.st.Do(func(tx *store.Tx) error {
		var err error
		roles, err = r.rolesOf(tx, tenant, sub)
		return err
	})
	return roles, "", err
}

// MembersRole names the role an unattended grant gives the first
// administrator: the first role, in name order, that may manage
// membership. A pack that declares none cannot be administered from
// inside, and says so.
func (r *Register) MembersRole() (string, error) {
	for _, spec := range r.pk.Model().Roles() {
		for _, perm := range spec.Permissions {
			if perm == auth.PermMembers {
				return spec.Name, nil
			}
		}
	}
	return "", fmt.Errorf("pack %s declares no role with the %q permission", r.pk.Name, auth.PermMembers)
}

// Members lists every grant; to someone who manages only some roles, the
// grants of those roles.
func (r *Register) Members(p *auth.Principal) ([]Member, error) {
	if !p.ManagesSomeRole() {
		return nil, fmt.Errorf("%s may not manage members", p.Acting)
	}
	rows, err := r.st.Query("SELECT sub, role, display, granted_by, granted_at, txid FROM `members` " +
		"WHERE tenant = " + store.Lit(p.Tenant))
	if err != nil {
		return nil, err
	}
	// A grant made without a display (a bootstrap, an invitation accepted
	// before the person's first sign-in carried a name) shows the name the
	// register has since recorded for the person.
	names, err := r.profileNames()
	if err != nil {
		return nil, err
	}
	out := make([]Member, 0, len(rows))
	for _, row := range rows {
		display := row.Str("display")
		if display == "" {
			display = names[row.Str("sub")]
		}
		out = append(out, Member{
			Sub: row.Str("sub"), Role: row.Str("role"), Display: display,
			GrantedBy: row.Str("granted_by"), GrantedAt: row.Int("granted_at"), TxID: row.Str("txid"),
		})
	}
	// Roles held by appointment are listed while their appointment is
	// current, with the record that gives them.
	var held []AppointmentHolding
	if err := r.st.Do(func(tx *store.Tx) error {
		var err error
		held, err = r.holdings(tx, p.Tenant, "")
		return err
	}); err != nil {
		return nil, err
	}
	for _, h := range held {
		out = append(out, Member{
			Sub: h.Sub, Role: h.Role, Display: names[h.Sub], GrantedBy: h.GrantedBy, GrantedAt: h.Since, TxID: h.TxID,
			Appointment: &AppointmentRef{Class: h.Class, Key: h.Key, Named: h.Named},
		})
	}
	out = slices.DeleteFunc(out, func(m Member) bool { return !p.ManagesRole(m.Role) })
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Sub != out[j].Sub {
			return out[i].Sub < out[j].Sub
		}
		return out[i].Role < out[j].Role
	})
	return out, nil
}

// GrantRole gives a subject a role.
//
// A display name given with the grant is recorded in the person's sealed
// profile, unless a name is already held; it is not kept with the grant.
func (r *Register) GrantRole(p *auth.Principal, sub, role, display, reason string) (*model.Transaction, error) {
	if !p.Can(auth.PermMembers) {
		return nil, fmt.Errorf("%s may not manage members", p.Acting)
	}
	sub, display = strings.TrimSpace(sub), strings.TrimSpace(display)
	if sub == "" || len(sub) > 256 {
		return nil, fmt.Errorf("a grant needs the subject it is for")
	}
	var txn *model.Transaction
	err := r.st.Do(func(tx *store.Tx) error {
		if r.pk.StepUpGrant(role) {
			if err := r.stepUp(tx, p, "grant", map[string]any{"sub": sub, "role": role, "display": display, "reason": reason},
				"Grant "+r.roleTitle(role)+" to "+orDefault(display, r.personName(tx, sub)),
				auth.ApprovalLine{Label: "Role", Value: r.roleTitle(role)}, auth.ApprovalLine{Label: "Person", Value: orDefault(display, r.personName(tx, sub))},
				auth.ApprovalLine{Label: "Reason", Value: reason}); err != nil {
				return err
			}
		}
		var err error
		txn, err = r.grant(tx, model.KindMemberGrant, principalAuthor(p), p.Tenant, sub, role, reason, nil)
		return err
	})
	if err != nil || display == "" {
		return txn, err
	}
	held, err := r.Profile(sub)
	if err == nil && held.Name == "" {
		_, err = r.SeeIdentity(sub, "", display)
	}
	return txn, err
}

// BootstrapMember grants a role on the deployer's behalf, at configure
// time. The author is the register itself and the message says why.
func (r *Register) BootstrapMember(sub, role string) (*model.Transaction, error) {
	var txn *model.Transaction
	err := r.st.Do(func(tx *store.Tx) error {
		var err error
		txn, err = r.grant(tx, model.KindMemberGrant, r.systemAuthor("configure"), r.opts.Tenant, strings.TrimSpace(sub), role,
			"Named by the deployer in the configure call.", nil)
		return err
	})
	return txn, err
}

// grant writes one membership row, with whatever else the same action
// changes (a redeemed invitation is spent in the same commit).
func (r *Register) grant(tx *store.Tx, kind string, author model.Author, tenant, sub, role, reason string,
	extra []model.WriteOp, refs ...model.Ref) (*model.Transaction, error) {
	spec := r.pk.Model().Role(role)
	if spec == nil {
		return nil, fmt.Errorf("no such role %q", role)
	}
	held, err := r.rolesOf(tx, tenant, sub)
	if err != nil {
		return nil, err
	}
	for _, other := range held {
		if other == role {
			return nil, fmt.Errorf("%s is already registered as %s", clip(sub, 24), role)
		}
		// Refused here rather than at the next sign-in: a grant that
		// breaches separation of duties would lock the person out of
		// both roles, and the log would show a grant that never worked.
		otherSpec := r.pk.Model().Role(other)
		if containsString(spec.IncompatibleWith, other) ||
			(otherSpec != nil && containsString(otherSpec.IncompatibleWith, role)) {
			return nil, fmt.Errorf("separation of duties: %s already holds %s, which may not be held with %s",
				clip(sub, 24), other, role)
		}
	}

	at := r.now()
	ops := append([]model.WriteOp{{
		Table: "members",
		Key:   map[string]any{"id": memberID(tenant, sub, role)},
		Values: map[string]any{
			"tenant": tenant, "sub": sub, "role": role, "display": "",
			"granted_by": author.Sub, "granted_at": at, "txid": model.TxIDPlaceholder,
		},
	}}, extra...)
	env := model.Envelope{
		Kind: kind, Tenant: tenant, Author: author, Timestamp: at,
		Message: composeMessage(clip(fmt.Sprintf("Grant %s to %s", role, clip(sub, 16)), model.MaxSummary),
			strings.TrimSpace(fmt.Sprintf("%s now holds the role %q (%s).\n%s",
				sub, role, orDefault(spec.Title, role), reason))),
		Refs: refs,
	}
	return r.commit(tx, env, ops)
}

// maxRefTarget is the longest target the log's ref index holds
// (tx_refs.target).
const maxRefTarget = 160

// organisationRefs relates a membership transaction to the organisation whose
// membership it changes, so that an organisation's membership can be read
// from the log by ref (GET /api/v1/log?ref_type=relates&target=...). It names
// the organisation's key, never a person. A key too long for the index gets
// no ref, rather than every change to its membership failing to commit.
func organisationRefs(key string) []model.Ref {
	target := "organisation:" + key
	if len(target) > maxRefTarget {
		return nil
	}
	return []model.Ref{{Type: model.RefRelates, Target: target}}
}

// inviteRef relates a transaction to the invitation it is about.
func inviteRef(id string) model.Ref { return model.Ref{Type: model.RefRelates, Target: "invite:" + id} }

// membershipRefs relates a transaction to an invitation and, when it brings
// its person into one, to the organisation.
func membershipRefs(inv *Invite) []model.Ref {
	refs := []model.Ref{inviteRef(inv.ID)}
	if inv.Organisation != "" {
		refs = append(refs, organisationRefs(inv.Organisation)...)
	}
	return refs
}

// RevokeRole takes a role away from a subject.
func (r *Register) RevokeRole(p *auth.Principal, sub, role, reason string) (*model.Transaction, error) {
	if !p.ManagesRole(role) {
		return nil, fmt.Errorf("%s may not manage the members of %s", p.Acting, role)
	}
	if !p.Can(auth.PermMembers) && strings.TrimSpace(reason) == "" {
		return nil, fmt.Errorf("say why the role is withdrawn")
	}
	var txn *model.Transaction
	err := r.st.Do(func(tx *store.Tx) error {
		row, err := tx.QueryOne("SELECT display FROM `members` WHERE id = " +
			store.Lit(memberID(p.Tenant, sub, role)))
		if err != nil {
			return err
		}
		if row == nil {
			return fmt.Errorf("no such member: %s does not hold %s", clip(sub, 24), role)
		}
		// A register nobody can administer cannot be put right from
		// inside, so the last grant of a role that manages membership
		// stays until someone else holds one.
		if spec := r.pk.Model().Role(role); spec != nil && containsString(spec.Permissions, auth.PermMembers) {
			others, err := r.otherAdministrators(tx, p.Tenant, sub)
			if err != nil {
				return err
			}
			if others == 0 {
				return fmt.Errorf("%s is the only member who may manage membership; grant that to someone else first",
					clip(sub, 24))
			}
		}
		if r.pk.StepUpRevoke(role) {
			if err := r.stepUp(tx, p, "revoke", map[string]any{"sub": sub, "role": role, "reason": reason},
				"Remove "+r.roleTitle(role)+" from "+r.personName(tx, sub),
				auth.ApprovalLine{Label: "Role", Value: r.roleTitle(role)}, auth.ApprovalLine{Label: "Person", Value: r.personName(tx, sub)},
				auth.ApprovalLine{Label: "Reason", Value: reason}); err != nil {
				return err
			}
		}
		at := r.now()
		env := model.Envelope{
			Kind: model.KindMemberRevoke, Tenant: p.Tenant, Author: principalAuthor(p), Timestamp: at,
			Message: composeMessage(
				clip(fmt.Sprintf("Revoke %s from %s", role, clip(sub, 16)), model.MaxSummary),
				strings.TrimSpace(fmt.Sprintf("%s no longer holds the role %q.\n%s", sub, role, reason))),
		}
		txn, err = r.commit(tx, env, []model.WriteOp{{
			Table: "members", Key: map[string]any{"id": memberID(p.Tenant, sub, role)}, Delete: true,
		}})
		return err
	})
	return txn, err
}

func (r *Register) otherAdministrators(tx *store.Tx, tenant, except string) (int, error) {
	rows, err := tx.Query("SELECT sub, role FROM `members` WHERE tenant = " + store.Lit(tenant))
	if err != nil {
		return 0, err
	}
	seen := map[string]bool{}
	for _, row := range rows {
		spec := r.pk.Model().Role(row.Str("role"))
		if row.Str("sub") == except || spec == nil || !containsString(spec.Permissions, auth.PermMembers) {
			continue
		}
		seen[row.Str("sub")] = true
	}
	// A role that manages membership may also be held through an
	// organisation: its administrators hold it, and so does a member no
	// access level narrows.
	orgs, err := tx.Query("SELECT organisation, role FROM `organisation_roles` WHERE tenant = " + store.Lit(tenant))
	if err != nil {
		return 0, err
	}
	for _, o := range orgs {
		spec := r.pk.Model().Role(o.Str("role"))
		if spec == nil || !containsString(spec.Permissions, auth.PermMembers) {
			continue
		}
		affs, err := r.affiliatesIn(tx, tenant, o.Str("organisation"))
		if err != nil {
			return 0, err
		}
		for _, a := range affs {
			if a.Sub != except && (a.Admin || a.Level == "") {
				seen[a.Sub] = true
			}
		}
	}
	return len(seen), nil
}

// -- invitations -----------------------------------------------------------

// CreateInvite issues an invitation and returns its secret, once.
// InviteRequest is everything an invitation can carry.
type InviteRequest struct {
	Role         string
	Label        string
	ValidFor     time.Duration
	To           *InviteRecipient
	Organisation string
	// Appointment is the natural key of the appointment record the person
	// will be bound to, and AppointmentClass its class when several
	// classes give the role.
	Appointment      string
	AppointmentClass string
	// Renews is the id of an invitation the caller's party issued that this
	// one replaces, for the same organisation and role. It is withdrawn in
	// the same transaction if it is still open.
	Renews string `json:",omitempty"`
	// Level is the access level the person joins the organisation at; empty,
	// the pack's default level for a colleague. The organisation's first
	// person administers it and joins at no level.
	Level string
}

// Invite issues an invitation. Whoever manages the register's members may
// invite anyone to any role. Whoever manages the members of one role may
// invite to that role, into no organisation or into one holding only roles
// they manage. An organisation's administrator may invite a colleague into
// their own organisation, to a role they hold themselves.
// The first person invited into an organisation will administer it.
func (r *Register) Invite(p *auth.Principal, req InviteRequest) (*Invite, string, error) {
	if req.To != nil && (len([]rune(req.To.Name)) > 128 || len([]rune(req.To.Organisation)) > 128) {
		return nil, "", fmt.Errorf("a name or organisation is at most 128 characters")
	}
	if req.To != nil && req.Label != "" {
		return nil, "", fmt.Errorf("an emailed invitation has no label: the name it is for is sealed")
	}
	if p.Withholds(auth.DenyInvite) {
		return nil, "", fmt.Errorf("%s may not invite anyone", p.Refusal())
	}
	var (
		inv    *Invite
		secret string
	)
	err := r.st.Do(func(tx *store.Tx) error {
		if r.pk.StepUpGrant(req.Role) {
			if err := r.stepUp(tx, p, "invite", req, "Invite someone as "+r.roleTitle(req.Role),
				auth.ApprovalLine{Label: "Role", Value: r.roleTitle(req.Role)}, auth.ApprovalLine{Label: "Organisation", Value: req.Organisation}); err != nil {
				return err
			}
		}
		var renew *inviteRenewal
		if req.Renews != "" {
			var err error
			if renew, err = r.renewalOf(tx, p, req.Renews, req.To); err != nil {
				return err
			}
		}
		if req.Appointment != "" {
			if req.Level != "" {
				return fmt.Errorf("an access level is held in an organisation, not in an appointment")
			}
			var err error
			inv, secret, err = r.inviteToAppointment(tx, p, req, renew)
			return err
		}
		org := (*inviteOrganisation)(nil)
		if req.Organisation != "" {
			exists, err := r.organisationExists(tx, p.Tenant, req.Organisation)
			if err != nil {
				return err
			}
			if !exists {
				return fmt.Errorf("no such organisation %q: bring it in or record it first", req.Organisation)
			}
			affiliates, err := r.affiliatesIn(tx, p.Tenant, req.Organisation)
			if err != nil {
				return err
			}
			org = &inviteOrganisation{key: req.Organisation, admin: len(affiliates) == 0}
			switch {
			case org.admin && req.Level != "":
				return fmt.Errorf("the first person of organisation %s administers it, whatever their level: invite them with none", req.Organisation)
			case org.admin:
			case req.Level != "":
				// Levels are the administrators' to give: anyone else who
				// may invite names none, and the person joins at the default.
				if err := r.mayAdminister(tx, p, org.key); err != nil {
					return fmt.Errorf("%s may not choose the access level a person joins organisation %s at: invite them with none", p.Refusal(), org.key)
				}
				if err := r.checkLevel(tx, p.Tenant, org.key, req.Level); err != nil {
					return err
				}
				org.level = req.Level
			default:
				// The default applies where it narrows a role the
				// organisation holds; elsewhere it would mean nothing.
				if d := r.pk.DefaultLevel(); d != "" {
					applies, err := r.levelApplies(tx, p.Tenant, org.key, d)
					if err != nil {
						return err
					}
					if applies {
						org.level = d
					}
				}
			}
		} else if req.Level != "" {
			return fmt.Errorf("an access level is held in an organisation: name the organisation")
		}
		narrowed, err := r.invitesNarrowed(tx, p, req.Role, org)
		if err != nil {
			return err
		}
		if narrowed && org != nil {
			org.issuedUnder = p.Acting
		}
		if !p.Can(auth.PermMembers) && !narrowed {
			// An organisation's administrator invites colleagues into the
			// organisation, where they inherit its roles. Personal roles
			// are granted by whoever manages members.
			if org == nil {
				return fmt.Errorf("%s may not manage members", p.Acting)
			}
			through, err := r.invitesThrough(tx, p, req.Role, org.key)
			if err != nil {
				return err
			}
			admin, err := r.isOrganisationAdmin(tx, p.Tenant, p.Sub, org.key)
			if err != nil {
				return err
			}
			if through {
				// The pack lets this role invite to this role, into the
				// organisation of a record it is scoped to.
			} else if !admin {
				return fmt.Errorf("%s may not invite into organisation %s", p.Acting, org.key)
			}
			if req.Role != "" && !through {
				held, err := r.organisationRolesIn(tx, p.Tenant, org.key)
				if err != nil {
					return err
				}
				if !slices.Contains(held, req.Role) {
					return fmt.Errorf("an organisation's administrator invites colleagues into the organisation, to share its roles; %s is not one of them", req.Role)
				}
				req.Role = ""
			}
		}
		if req.Role == "" && org == nil {
			return fmt.Errorf("an invitation names a role, an organisation, or both")
		}
		if req.Role != "" {
			if _, err := r.roleKind(req.Role, org != nil); err != nil {
				return err
			}
		}
		inv, secret, err = r.createInvite(tx, principalAuthor(p), p.Tenant, req.Role, req.Label, req.ValidFor, req.To, org, nil, renew)
		return err
	})
	return inv, secret, err
}

// invitesNarrowed says whether the caller invites to role by managing that
// role alone: into no organisation, or into one all of whose roles they
// manage, so that nobody is brought into an organisation whose roles are
// someone else's to give.
func (r *Register) invitesNarrowed(tx *store.Tx, p *auth.Principal, role string, org *inviteOrganisation) (bool, error) {
	if p.Can(auth.PermMembers) || role == "" || !p.ManagesRole(role) {
		return false, nil
	}
	if org == nil {
		return true, nil
	}
	held, err := r.organisationRolesIn(tx, p.Tenant, org.key)
	if err != nil {
		return false, err
	}
	return !slices.ContainsFunc(held, func(h string) bool { return !p.ManagesRole(h) }), nil
}

// issuedByParty says whether the caller's party issued an invitation.
//
// A party is the role an invitation was issued under, and the firm it was
// issued for under that role: two firms that hold one role are two parties.
// The caller acting in that role is of the party as sameFirmUnderRole says.
// The caller is also of the party when they administer the organisation the
// invitation brings its person into and the issuer belongs to it.
//
// The role is the issuing transaction's author's and the organisations are
// read now, so invitations issued before this rule are covered too. It fills
// inv.IssuedUnder.
func (r *Register) issuedByParty(tx *store.Tx, p *auth.Principal, row store.Row, inv *Invite) (bool, error) {
	issued, err := tx.QueryOne("SELECT author_role FROM `transactions` WHERE txid = " + store.Lit(row.Str("txid")))
	if err != nil {
		return false, err
	}
	if issued != nil {
		inv.IssuedUnder = issued.Str("author_role")
	}
	if inv.IssuedUnder != "" && inv.IssuedUnder == p.Acting {
		same, err := r.sameFirmUnderRole(tx, p, inv, inv.IssuedUnder)
		if err != nil || same {
			return same, err
		}
	}
	if inv.Organisation == "" {
		return false, nil
	}
	admin, err := r.isOrganisationAdmin(tx, p.Tenant, p.Sub, inv.Organisation)
	if err != nil || !admin {
		return false, err
	}
	belongs, _, err := r.affiliationIn(tx, p.Tenant, inv.CreatedBy, inv.Organisation)
	return belongs, err
}

// sameFirmUnderRole says whether the caller, acting in role, is of the firm
// an invitation was issued for under it:
//
//   - the issuer is always of it;
//   - an invitation into an organisation that holds the role is that
//     organisation's: its members are of it, and no one else;
//   - otherwise, when the issuer holds the role through organisations, the
//     members of those organisations are;
//   - otherwise, when the issuer holds the role by a grant of their own, a
//     role held by a person, anyone acting in it is, as before firms;
//   - otherwise, the issuer alone: one who has left the firm through which
//     they held the role keeps their invitations to themselves.
func (r *Register) sameFirmUnderRole(tx *store.Tx, p *auth.Principal, inv *Invite, role string) (bool, error) {
	if p.Sub == inv.CreatedBy {
		return true, nil
	}
	if inv.Organisation != "" {
		held, err := r.organisationRolesIn(tx, p.Tenant, inv.Organisation)
		if err != nil {
			return false, err
		}
		if slices.Contains(held, role) {
			belongs, _, err := r.affiliationIn(tx, p.Tenant, p.Sub, inv.Organisation)
			return belongs, err
		}
	}
	affs, err := r.affiliationsIn(tx, p.Tenant, inv.CreatedBy)
	if err != nil {
		return false, err
	}
	firms := 0
	for _, a := range affs {
		held, err := r.organisationRolesIn(tx, p.Tenant, a.Organisation)
		if err != nil {
			return false, err
		}
		if !slices.Contains(held, role) {
			continue
		}
		firms++
		belongs, _, err := r.affiliationIn(tx, p.Tenant, p.Sub, a.Organisation)
		if err != nil || belongs {
			return belongs, err
		}
	}
	if firms > 0 {
		return false, nil
	}
	granted, err := tx.QueryOne("SELECT role FROM `members` WHERE tenant = " + store.Lit(p.Tenant) +
		" AND sub = " + store.Lit(inv.CreatedBy) + " AND role = " + store.Lit(role))
	return granted != nil, err
}

// invitesThrough says whether a pack's invitation rule lets the caller
// invite to role into the organisation keyed key: the rule names the
// caller's acting role and the role, and the record of the rule's class
// with that natural key is within the caller's scope.
func (r *Register) invitesThrough(tx *store.Tx, p *auth.Principal, role, key string) (bool, error) {
	rule := r.pk.InvitationRule(p.Acting, role)
	if rule == nil {
		return false, nil
	}
	class := r.pk.Class(rule.Class)
	row, err := tx.QueryOne("SELECT id FROM `objects` WHERE tenant = " + store.Lit(p.Tenant) +
		" AND class = " + store.Lit(class.Name) + " AND natural_key = " + store.Lit(key))
	if err != nil || row == nil {
		return false, err
	}
	return r.checkScope(tx, p, class, row.Str("id")) == nil, nil
}

func (r *Register) CreateInvite(p *auth.Principal, role, label string, validFor time.Duration) (*Invite, string, error) {
	if !p.Can(auth.PermMembers) || p.Withholds(auth.DenyInvite) {
		return nil, "", fmt.Errorf("%s may not manage members", p.Refusal())
	}
	var (
		inv    *Invite
		secret string
	)
	err := r.st.Do(func(tx *store.Tx) error {
		var err error
		inv, secret, err = r.createInvite(tx, principalAuthor(p), p.Tenant, role, label, validFor, nil, nil, nil, nil)
		return err
	})
	return inv, secret, err
}

// CreateEmailedInvite issues an invitation for a person the register
// will write to. Their address and name are sealed, so there is no label:
// a label is written in the clear, and it would be the same name.
func (r *Register) CreateEmailedInvite(p *auth.Principal, role string, validFor time.Duration, to InviteRecipient) (*Invite, string, error) {
	if !p.Can(auth.PermMembers) || p.Withholds(auth.DenyInvite) {
		return nil, "", fmt.Errorf("%s may not manage members", p.Refusal())
	}
	if len([]rune(to.Name)) > 128 || len([]rune(to.Organisation)) > 128 {
		return nil, "", fmt.Errorf("a name or organisation is at most 128 characters")
	}
	var (
		inv    *Invite
		secret string
	)
	err := r.st.Do(func(tx *store.Tx) error {
		var err error
		inv, secret, err = r.createInvite(tx, principalAuthor(p), p.Tenant, role, "", validFor, &to, nil, nil, nil)
		return err
	})
	return inv, secret, err
}

// BootstrapInvite issues the first administrator's invitation at
// configure time, when there is nobody yet who could issue one. With an
// organisation, the person joins it as its administrator, and holds the role
// through it.
func (r *Register) BootstrapInvite(role string, validFor time.Duration, organisation string) (*Invite, string, error) {
	var (
		inv    *Invite
		secret string
	)
	var org *inviteOrganisation
	if organisation != "" {
		org = &inviteOrganisation{key: organisation, admin: true}
	}
	err := r.st.Do(func(tx *store.Tx) error {
		var err error
		inv, secret, err = r.createInvite(tx, r.systemAuthor("configure"), r.opts.Tenant, role,
			"First administrator", validFor, nil, org, nil, nil)
		return err
	})
	return inv, secret, err
}

func (r *Register) createInvite(tx *store.Tx, author model.Author, tenant, role, label string,
	validFor time.Duration, to *InviteRecipient, org *inviteOrganisation, appt *inviteAppointment, renew *inviteRenewal) (*Invite, string, error) {
	spec := r.pk.Model().Role(role)
	if role == "" && org != nil {
		spec = &auth.RoleSpec{Name: "", Title: "member of organisation " + org.key}
	}
	if spec == nil {
		return nil, "", fmt.Errorf("no such role %q", role)
	}
	if err := renew.matches(role, org, appt); err != nil {
		return nil, "", err
	}
	if validFor <= 0 {
		validFor = DefaultInviteLifetime
	}
	if validFor > MaxInviteLifetime {
		return nil, "", fmt.Errorf("an invitation is valid for at most %d days", int(MaxInviteLifetime.Hours()/24))
	}
	label = strings.TrimSpace(label)
	if len([]rune(label)) > 96 {
		return nil, "", fmt.Errorf("an invitation label is at most 96 characters")
	}
	rawID, rawSecret := make([]byte, 8), make([]byte, 32)
	if _, err := rand.Read(rawID); err != nil {
		return nil, "", err
	}
	if _, err := rand.Read(rawSecret); err != nil {
		return nil, "", err
	}
	secret := base64.RawURLEncoding.EncodeToString(rawSecret)
	hash := sha256.Sum256([]byte(secret))

	at := r.now()
	inv := &Invite{
		ID: hex.EncodeToString(rawID), Role: role, Label: label, CreatedBy: author.Sub,
		CreatedAt: at, ExpiresAt: at + int64(validFor.Seconds()), Status: "open",
	}
	grants := fmt.Sprintf("grants the role %q (%s)", role, orDefault(spec.Title, role))
	if appt != nil {
		grants = fmt.Sprintf("binds to %s %s, which gives the role %q (%s) while it is current,",
			strings.ReplaceAll(appt.class, "_", " "), appt.key, role, orDefault(spec.Title, role))
	}
	env := model.Envelope{
		Kind: model.KindInviteCreate, Tenant: tenant, Author: author, Timestamp: at,
		Message: composeMessage(
			clip(fmt.Sprintf("Invite %s as %s", orDefault(label, "someone"), role), model.MaxSummary),
			fmt.Sprintf("Invitation %s %s to whoever opens it and signs in, once, "+
				"before %s.\nThe link's secret is not part of this record; only its hash is.",
				inv.ID, grants, time.Unix(inv.ExpiresAt, 0).UTC().Format(time.RFC3339))),
	}
	ops := []model.WriteOp{{
		Table: "invites",
		Key:   map[string]any{"id": inv.ID},
		Values: map[string]any{
			"tenant": tenant, "role": role, "label": label, "secret_hash": model.Binary(hash[:]),
			"created_by": author.Sub, "created_at": at, "expires_at": inv.ExpiresAt,
			"used_by": "", "used_at": int64(0), "revoked": false, "txid": model.TxIDPlaceholder,
		},
	}}
	if org != nil {
		inv.Organisation, inv.OrganisationAdmin = org.key, org.admin
		ops = append(ops, model.WriteOp{
			Table: "invite_organisations", Key: map[string]any{"id": inv.ID},
			Values: map[string]any{"organisation": org.key, "admin": org.admin},
		})
		if org.issuedUnder != "" {
			ops = append(ops, model.WriteOp{
				Table: "invite_narrowed", Key: map[string]any{"id": inv.ID},
				Values: map[string]any{"role": org.issuedUnder},
			})
		}
		if org.level != "" {
			inv.Level = org.level
			ops = append(ops, model.WriteOp{
				Table: "invite_levels", Key: map[string]any{"id": inv.ID},
				Values: map[string]any{"level": org.level},
			})
		}
	}
	env.Refs = membershipRefs(inv)
	forgetScope := ""
	if renew != nil {
		more, scope, err := r.renewalOps(tx, author.Sub, inv.ID, renew.old, at)
		if err != nil {
			return nil, "", err
		}
		ops, forgetScope = append(ops, more...), scope
		inv.Renews = renew.old.ID
		env.Refs = append(env.Refs, inviteRef(renew.old.ID))
		env.Message += fmt.Sprintf("\nIt renews invitation %s.", renew.old.ID)
	}
	if appt != nil {
		inv.AppointmentClass, inv.Appointment = appt.class, appt.key
		ops = append(ops, model.WriteOp{
			Table: "invite_appointments", Key: map[string]any{"id": inv.ID},
			Values: map[string]any{"class": appt.class, "natural_key": appt.key},
		})
	}
	if to != nil {
		sealed := *to
		sealed.Secret = secret
		more, err := r.sealRecipient(tx, tenant, inv.ID, at, sealed)
		if err != nil {
			return nil, "", err
		}
		ops = append(ops, more...)
	}
	_, err := r.commit(tx, env, ops)
	if err != nil {
		return nil, "", err
	}
	if forgetScope != "" {
		r.ring.Forget(forgetScope)
	}
	return inv, secret, nil
}

type inviteOrganisation struct {
	key   string
	admin bool
	// issuedUnder is the role of an inviter who manages only some roles.
	issuedUnder string
	// level is the access level the person joins at.
	level string
}

// narrowedInviteStands checks an invitation issued by someone who manages
// only some roles against the organisation as it is now: one that has since
// taken on a role they do not manage is no longer theirs to bring anyone into.
func (r *Register) narrowedInviteStands(tx *store.Tx, tenant string, inv *Invite) (bool, error) {
	row, err := tx.QueryOne("SELECT role FROM `invite_narrowed` WHERE id = " + store.Lit(inv.ID))
	if err != nil || row == nil {
		return err == nil, err
	}
	spec := r.pk.Model().Role(row.Str("role"))
	if spec == nil || !spec.Manages(inv.Role) {
		return false, nil
	}
	held, err := r.organisationRolesIn(tx, tenant, inv.Organisation)
	if err != nil {
		return false, err
	}
	return !slices.ContainsFunc(held, func(h string) bool { return !spec.Manages(h) }), nil
}

func (r *Register) inviteOrganisationOf(tx *store.Tx, inv *Invite) error {
	row, err := tx.QueryOne("SELECT organisation, admin FROM `invite_organisations` WHERE id = " + store.Lit(inv.ID))
	if err != nil || row == nil {
		return err
	}
	inv.Organisation, inv.OrganisationAdmin = row.Str("organisation"), row.Bool("admin")
	level, err := tx.QueryOne("SELECT level FROM `invite_levels` WHERE id = " + store.Lit(inv.ID))
	if err != nil {
		return err
	}
	if level != nil {
		inv.Level = level.Str("level")
	}
	return nil
}

func (r *Register) decodeInvite(row store.Row) *Invite {
	inv := &Invite{
		ID: row.Str("id"), Role: row.Str("role"), Label: row.Str("label"),
		CreatedBy: row.Str("created_by"), CreatedAt: row.Int("created_at"), ExpiresAt: row.Int("expires_at"),
		UsedBy: row.Str("used_by"), UsedAt: row.Int("used_at"), Status: "open",
	}
	switch {
	case row.Bool("revoked"):
		inv.Status = "revoked"
	case inv.UsedBy != "":
		inv.Status = "used"
	case r.now() > inv.ExpiresAt:
		inv.Status = "expired"
	}
	return inv
}

// Invites lists, newest first, the invitations the caller's party issued:
// those issued under the role they act in, and, for an organisation's
// administrator, those issued into the organisation by its own people. With
// the invitations permission, every invitation, to read. Neither the secret
// nor its hash is served; who an open invitation is for, who issued it and
// who used one are shown to the party that issued it, and to an overseer
// cleared for personal data.
func (r *Register) Invites(p *auth.Principal) ([]*Invite, error) {
	names, err := r.profileNames()
	if err != nil {
		return nil, err
	}
	var out []*Invite
	err = r.st.Do(func(tx *store.Tx) error {
		rows, err := tx.Query("SELECT * FROM `invites` WHERE tenant = " + store.Lit(p.Tenant))
		if err != nil {
			return err
		}
		out = make([]*Invite, 0, len(rows))
		for _, row := range rows {
			inv, ok, err := r.showInvite(tx, p, row, names)
			if err != nil {
				return err
			}
			if ok {
				out = append(out, inv)
			}
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt > out[j].CreatedAt })
	return out, nil
}

// showInvite reads one invitation as the caller may see it, and says
// whether they may see it at all, under the rule Invites describes.
func (r *Register) showInvite(tx *store.Tx, p *auth.Principal, row store.Row, names map[string]string) (*Invite, bool, error) {
	inv := r.decodeInvite(row)
	if err := r.inviteOrganisationOf(tx, inv); err != nil {
		return nil, false, err
	}
	if err := r.inviteAppointmentOf(tx, inv); err != nil {
		return nil, false, err
	}
	if err := r.inviteRevocationOf(tx, inv); err != nil {
		return nil, false, err
	}
	if err := r.inviteRenewalOf(tx, inv); err != nil {
		return nil, false, err
	}
	ours, err := r.issuedByParty(tx, p, row, inv)
	if err != nil {
		return nil, false, err
	}
	if !ours && !p.Can(auth.PermInvitations) {
		return nil, false, nil
	}
	if err := r.inviteeOf(tx, inv); err != nil {
		return nil, false, err
	}
	if inv.Organisation != "" && inv.Status == "open" {
		if inv.OrganisationRoles, err = r.organisationRolesIn(tx, p.Tenant, inv.Organisation); err != nil {
			return nil, false, err
		}
	}
	if ours || p.PII {
		inv.UsedByDisplay = names[inv.UsedBy]
		inv.CreatedByDisplay = names[inv.CreatedBy]
		inv.RevokedByDisplay = names[inv.RevokedBy]
	} else {
		inv.To = nil
	}
	return inv, true, nil
}

// RevokeInvite withdraws an invitation nobody has used, saying why when the
// caller gives a reason. When, by whom and why are kept with the invitation.
func (r *Register) RevokeInvite(p *auth.Principal, id, reason string) (*model.Transaction, error) {
	reason, err := oneLineReason(reason)
	if err != nil {
		return nil, err
	}
	if len([]rune(reason)) > MaxRevokeReason {
		return nil, fmt.Errorf("a reason for withdrawing is at most %d characters; it is kept for good, so leave personal details out of it", MaxRevokeReason)
	}
	var txn *model.Transaction
	err = r.st.Do(func(tx *store.Tx) error {
		row, err := tx.QueryOne("SELECT * FROM `invites` WHERE id = " + store.Lit(id) +
			" AND tenant = " + store.Lit(p.Tenant))
		if err != nil {
			return err
		}
		if row == nil {
			return fmt.Errorf("no such invitation")
		}
		inv := r.decodeInvite(row)
		if err := r.inviteOrganisationOf(tx, inv); err != nil {
			return err
		}
		if ours, err := r.issuedByParty(tx, p, row, inv); err != nil {
			return err
		} else if !ours {
			return fmt.Errorf("%s may not withdraw this invitation: another party issued it", p.Acting)
		}
		if inv.Status != "open" {
			return fmt.Errorf("invitation %s is not awaiting anyone: it is %s", id, inv.Status)
		}
		at := r.now()
		env := model.Envelope{
			Kind: model.KindInviteRevoke, Tenant: p.Tenant, Author: principalAuthor(p), Timestamp: at,
			Message: composeMessage(clip(fmt.Sprintf("Withdraw the invitation for %s", orDefault(inv.Label, inv.Role)), model.MaxSummary),
				strings.TrimSpace(fmt.Sprintf("Invitation %s is withdrawn.\n%s", id, reason))),
			Refs: membershipRefs(inv),
		}
		ops, scope, err := r.withdrawOps(tx, p.Sub, id, reason, at)
		if err != nil {
			return err
		}
		txn, err = r.commit(tx, env, ops)
		if err == nil && scope != "" {
			r.ring.Forget(scope)
		}
		return err
	})
	return txn, err
}

// withdrawOps returns the writes that withdraw an open invitation: the
// flag, when, by whom and why, and the destruction of its recipient, with
// the key scope to forget once they commit.
func (r *Register) withdrawOps(tx *store.Tx, by, id, reason string, at int64) ([]model.WriteOp, string, error) {
	forget, scope, err := r.forgetRecipient(tx, id, at)
	if err != nil {
		return nil, "", err
	}
	return append([]model.WriteOp{
		{Table: "invites", Key: map[string]any{"id": id}, Values: map[string]any{"revoked": true}},
		{Table: "invite_revocations", Key: map[string]any{"id": id}, Values: map[string]any{
			"revoked_at": at, "revoked_by": by, "reason": reason, "txid": model.TxIDPlaceholder,
		}},
	}, forget...), scope, nil
}

// inviteRevocationOf fills when, by whom and why a withdrawn invitation was
// withdrawn, when that was kept.
func (r *Register) inviteRevocationOf(tx *store.Tx, inv *Invite) error {
	if inv.Status != "revoked" {
		return nil
	}
	row, err := tx.QueryOne("SELECT revoked_at, revoked_by, reason FROM `invite_revocations` WHERE id = " + store.Lit(inv.ID))
	if err != nil || row == nil {
		return err
	}
	inv.RevokedAt, inv.RevokedBy, inv.RevokedReason = row.Int("revoked_at"), row.Str("revoked_by"), row.Str("reason")
	return nil
}

// openInvite finds a usable invitation and checks the secret against it.
func (r *Register) openInvite(tx *store.Tx, tenant, id, secret string) (*Invite, error) {
	row, err := tx.QueryOne("SELECT * FROM `invites` WHERE id = " + store.Lit(id) +
		" AND tenant = " + store.Lit(tenant))
	if err != nil {
		return nil, err
	}
	// The hash is compared even when there is no row, so a wrong id and
	// a wrong secret take the same time to refuse.
	want := make([]byte, sha256.Size)
	if row != nil {
		want = row.Bytes("secret_hash")
	}
	got := sha256.Sum256([]byte(secret))
	match := subtle.ConstantTimeCompare(got[:], want) == 1
	if row == nil || !match {
		return nil, ErrInvite
	}
	inv := r.decodeInvite(row)
	if inv.Status != "open" {
		return nil, ErrInvite
	}
	if err := r.inviteOrganisationOf(tx, inv); err != nil {
		return nil, err
	}
	if stands, err := r.narrowedInviteStands(tx, tenant, inv); err != nil {
		return nil, err
	} else if !stands {
		return nil, ErrInvite
	}
	if err := r.inviteAppointmentOf(tx, inv); err != nil {
		return nil, err
	}
	return inv, nil
}

// CheckInvite reports what an invitation would grant, without using it.
func (r *Register) CheckInvite(tenant, id, secret string) (*Invite, error) {
	var inv *Invite
	err := r.st.Do(func(tx *store.Tx) error {
		var err error
		inv, err = r.openInvite(tx, tenant, id, secret)
		return err
	})
	return inv, err
}

// RedeemInvite grants the invitation's role to the subject presenting
// it, and spends the invitation in the same commit. The author of the
// transaction is the person who redeemed: they hold no role yet, and
// the record says that too.
func (r *Register) RedeemInvite(tenant, sub, id, secret string) (*Invite, *model.Transaction, error) {
	sub = strings.TrimSpace(sub)
	if sub == "" || len(sub) > 256 {
		return nil, nil, fmt.Errorf("an invitation is redeemed by a signed-in person")
	}
	var (
		inv *Invite
		txn *model.Transaction
	)
	err := r.st.Do(func(tx *store.Tx) error {
		var err error
		if inv, err = r.openInvite(tx, tenant, id, secret); err != nil {
			return err
		}
		at := r.now()
		spend := model.WriteOp{
			Table: "invites", Key: map[string]any{"id": id},
			Values: map[string]any{"used_by": sub, "used_at": at},
		}
		forget, scope, err := r.forgetRecipient(tx, id, at)
		if err != nil {
			return err
		}
		ops := append([]model.WriteOp{spend}, forget...)
		if inv.Appointment != "" {
			txn, err = r.bindAppointment(tx, tenant, sub, inv, ops, at)
			if err == nil {
				inv.UsedBy, inv.UsedAt, inv.Status = sub, at, "used"
				if scope != "" {
					r.ring.Forget(scope)
				}
			}
			return err
		}
		kind := ""
		if inv.Role != "" {
			if kind, err = r.roleKind(inv.Role, inv.Organisation != ""); err != nil {
				return err
			}
		}
		// A person belongs to one organisation, and acts for it.
		if inv.Organisation != "" {
			affs, err := r.affiliationsIn(tx, tenant, sub)
			if err != nil {
				return err
			}
			for _, a := range affs {
				if a.Organisation != inv.Organisation {
					return fmt.Errorf("%w: you already belong to organisation %s; leave it first", ErrOneOrganisation, a.Organisation)
				}
			}
		}
		if inv.Organisation != "" {
			ops = append(ops, model.WriteOp{
				Table: "affiliations", Key: map[string]any{"tenant": tenant, "sub": sub, "organisation": inv.Organisation},
				Values: map[string]any{"admin": inv.OrganisationAdmin, "since": at, "txid": model.TxIDPlaceholder},
			})
			// The person holds the level the invitation gives, and no other.
			levelKey := map[string]any{"tenant": tenant, "sub": sub, "organisation": inv.Organisation}
			if inv.Level != "" {
				ops = append(ops, model.WriteOp{Table: "affiliation_levels", Key: levelKey,
					Values: map[string]any{"level": inv.Level, "since": at, "txid": model.TxIDPlaceholder}})
			} else {
				ops = append(ops, model.WriteOp{Table: "affiliation_levels", Key: levelKey, Delete: true})
			}
			// Joining brings every role the organisation holds, and with an
			// organisation role, the organisation takes it on; the person
			// must be able to hold all of them together.
			orgRoles, err := r.organisationRolesIn(tx, tenant, inv.Organisation)
			if err != nil {
				return err
			}
			if kind == HeldByOrganisation && !slices.Contains(orgRoles, inv.Role) {
				orgRoles = append(orgRoles, inv.Role)
				ops = append(ops, model.WriteOp{
					Table: "organisation_roles", Key: map[string]any{"tenant": tenant, "organisation": inv.Organisation, "role": inv.Role},
					Values: map[string]any{"since": at, "txid": model.TxIDPlaceholder},
				})
			}
			mine, err := r.rolesOf(tx, tenant, sub)
			if err != nil {
				return err
			}
			all := append(append([]string{}, mine...), orgRoles...)
			if kind == HeldByPerson {
				all = append(all, inv.Role)
			}
			if err := r.checkCompatible(sub, all); err != nil {
				return err
			}
		}
		reason := fmt.Sprintf("Invitation %s, issued by %s.", inv.ID, inv.CreatedBy)
		if kind == HeldByPerson {
			txn, err = r.grant(tx, model.KindInviteRedeem, model.Author{Sub: sub, Role: "invitee"}, tenant, sub, inv.Role, reason, ops,
				membershipRefs(inv)...)
		} else {
			summary := fmt.Sprintf("%s joins organisation %s", clip(sub, 16), inv.Organisation)
			if kind == HeldByOrganisation {
				summary = fmt.Sprintf("%s joins organisation %s as %s", clip(sub, 16), inv.Organisation, inv.Role)
			}
			txn, err = r.commit(tx, model.Envelope{
				Kind: model.KindInviteRedeem, Tenant: tenant, Author: model.Author{Sub: sub, Role: "invitee"}, Timestamp: at,
				Message: composeMessage(clip(summary, model.MaxSummary), reason),
				Refs:    membershipRefs(inv),
			}, ops)
		}
		if err == nil {
			inv.UsedBy, inv.UsedAt, inv.Status = sub, at, "used"
			if scope != "" {
				r.ring.Forget(scope)
			}
		}
		return err
	})
	if err != nil {
		return nil, nil, err
	}
	return inv, txn, nil
}

// Administered reports whether anybody holds a granted role that may
// manage membership.
func (r *Register) Administered() (bool, error) {
	n := 0
	err := r.st.Do(func(tx *store.Tx) error {
		var err error
		n, err = r.otherAdministrators(tx, r.opts.Tenant, "")
		return err
	})
	return n > 0, err
}

// BootstrapOrganisation records, at configure time, the organisation the
// first administrators belong to, so the administrator role is held by an
// organisation from the start and its administrators can invite and manage
// their colleagues. The payload is a record of the pack's organisation class;
// an organisation already recorded under its key is left as it is.
func (r *Register) BootstrapOrganisation(payload map[string]any) (key string, created bool, err error) {
	class, err := r.organisationClass()
	if err != nil {
		return "", false, err
	}
	if err := class.Compiled().Validate(payload); err != nil {
		return "", false, fmt.Errorf("the organisation does not match the %s schema: %w", class.Name, err)
	}
	key = fmt.Sprint(unwrap(payload[class.NaturalKey]))
	err = r.st.Do(func(tx *store.Tx) error {
		exists, err := r.organisationExists(tx, r.opts.Tenant, key)
		if err != nil || exists {
			return err
		}
		at := r.now()
		w := newWriteCtx(r.opts.Tenant, at)
		author := r.systemAuthor("configure")
		w.by = author.Sub
		_, ops, err := r.createOps(tx, w, class, payload, "")
		if err != nil {
			return err
		}
		_, err = r.commit(tx, model.Envelope{
			Kind: model.KindOrganisationRecord, Tenant: r.opts.Tenant, Author: author, Timestamp: at,
			Message: clip("Record organisation "+key+", named by the deployer in the configure call", model.MaxSummary),
		}, ops)
		created = err == nil
		return err
	})
	return key, created, err
}

// BootstrapAffiliation makes a person an administrator of the bootstrap
// organisation, holding the role through it, on the deployer's behalf: the
// first administrator named in the configure call, or one who joined before
// the organisation was named. A person who already administers it is left
// alone; one who belongs to another organisation is refused.
func (r *Register) BootstrapAffiliation(sub, role, organisation string) (*model.Transaction, error) {
	sub = strings.TrimSpace(sub)
	var txn *model.Transaction
	err := r.st.Do(func(tx *store.Tx) error {
		kind, err := r.roleKind(role, true)
		if err != nil {
			return err
		}
		affs, err := r.affiliationsIn(tx, r.opts.Tenant, sub)
		if err != nil {
			return err
		}
		for _, a := range affs {
			if a.Organisation != organisation {
				return fmt.Errorf("%w: %s already belongs to organisation %s", ErrOneOrganisation, clip(sub, 24), a.Organisation)
			}
		}
		if belongs, admin, err := r.affiliationIn(tx, r.opts.Tenant, sub, organisation); err != nil || (belongs && admin) {
			return err
		}
		at := r.now()
		ops := []model.WriteOp{{
			Table: "affiliations", Key: map[string]any{"tenant": r.opts.Tenant, "sub": sub, "organisation": organisation},
			Values: map[string]any{"admin": true, "since": at, "txid": model.TxIDPlaceholder},
		}}
		orgRoles, err := r.organisationRolesIn(tx, r.opts.Tenant, organisation)
		if err != nil {
			return err
		}
		if kind == HeldByOrganisation && !slices.Contains(orgRoles, role) {
			ops = append(ops, model.WriteOp{
				Table: "organisation_roles", Key: map[string]any{"tenant": r.opts.Tenant, "organisation": organisation, "role": role},
				Values: map[string]any{"since": at, "txid": model.TxIDPlaceholder},
			})
		}
		txn, err = r.commit(tx, model.Envelope{
			Kind: model.KindAffiliationAdmin, Tenant: r.opts.Tenant, Author: r.systemAuthor("configure"), Timestamp: at,
			Message: clip(fmt.Sprintf("%s administers organisation %s as %s, named by the deployer in the configure call", clip(sub, 16), organisation, role), model.MaxSummary),
			Refs:    organisationRefs(organisation),
		}, ops)
		return err
	})
	return txn, err
}
