// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE.

package auth

import (
	"errors"
	"fmt"
	"slices"
	"sort"
	"strings"
)

// Permissions the register understands. A permission is either a bare
// verb or a verb scoped to a name, written "verb:name"; "verb:*" grants
// the verb over every name.
const (
	PermRead        = "read"        // read records of a class
	PermPropose     = "propose"     // start a workflow
	PermApprove     = "approve"     // decide a workflow
	PermExplorer    = "explorer"    // read the transaction log
	PermProofs      = "proofs"      // fetch proofs and evidence bundles
	PermCheckpoints = "checkpoints" // read and issue root checkpoints
	PermRetention   = "retention"   // run a policy-gated prune
	PermErasure     = "erasure"     // run a data-subject erasure
	PermSchema      = "schema"      // register schemas and policies
	PermKeys        = "keys"        // enrol customer key-encryption keys
	PermAdmin       = "admin"       // webhooks, export, standby control
	PermMembers     = "members"     // grant and revoke roles, invite people
	// PermInvitations lists every invitation, whoever issued it, and
	// withdraws none: oversight of who is being let in.
	PermInvitations = "invitations"
	// PermOrganisationMembers lists the people of every organisation, and
	// changes none. A person reads their own organisation's people without
	// it.
	PermOrganisationMembers = "organisation_members"
	// PermOrganisationAdmins names an administrator of an organisation all
	// of whose roles the caller manages, saying why: for a firm whose
	// administrators have gone. It changes nothing else in the organisation.
	PermOrganisationAdmins = "organisation_admins"
	// PermMemberEmails reads the email of every organisation's joined
	// people on its members list, where the pack shows them at all. An
	// organisation's administrators read their own people's without it.
	PermMemberEmails = "member_emails"
	// PermInsights reads the counts of how an app's pages are used
	// (internal/insights). Anyone signed in sends them; only this reads them.
	PermInsights = "insights"
)

// membersOn is the prefix of the members permission narrowed to a role.
const membersOn = PermMembers + ":"

// Acts an access level's deny list can take away that no permission
// gates: inviting through the pack's invitation rules (or by the members
// permissions), bringing a record in from a source, uploading a
// document, and answering a two-party proposal as its named counterparty.
const (
	DenyInvite = "invite"
	DenyImport = "import"
	DenyUpload = "upload"
	DenyAccept = "accept"
)

// DenyWords are the deny entries that name an act, not a permission.
var DenyWords = []string{DenyInvite, DenyImport, DenyUpload, DenyAccept}

// Denies says whether a deny list takes a permission away. An entry
// takes away the permission it names exactly; a bare verb, or the verb
// with ":*", takes away the verb over every name.
func Denies(deny []string, perm string) bool {
	verb, _, _ := strings.Cut(perm, ":")
	for _, d := range deny {
		if d == perm || d == verb || d == verb+":*" {
			return true
		}
	}
	return false
}

// RoleSpec is one role in a register's role model, declared by the
// schema pack.
type RoleSpec struct {
	Name string `json:"name"`
	// Title is the human name shown in the explorer.
	Title string `json:"title,omitempty"`
	// Summary says what the role does, in a sentence an invitation can carry.
	Summary string `json:"summary,omitempty"`
	// Held says how the role is held: "person" (the default), granted to
	// one named person; "organisation", held by an organisation whose
	// members inherit it; "either", by an organisation when granted with
	// one and by the person otherwise; "appointment", given by an
	// appointment the register records and never by an invitation.
	Held string `json:"held,omitempty"`
	// OIDCRoles are the identity-provider roles that grant this role.
	OIDCRoles []string `json:"oidc_roles"`
	// Permissions are the verbs this role carries.
	Permissions []string `json:"permissions"`
	// PII clears the role to see personal data in the clear. A role
	// without it sees those fields redacted, whatever else it may read.
	PII bool `json:"pii,omitempty"`
	// IncompatibleWith names roles that may not be held alongside this
	// one. A caller who holds both is refused rather than silently
	// acting under the more powerful of the two: separation of duties is
	// only real if the system notices when it is breached.
	IncompatibleWith []string `json:"incompatible_with,omitempty"`
	// HistoryActors shows who made each change in the histories and logs
	// the role may read: the author's name, email and organisation, from
	// their sealed profile. Without it a change names its author by
	// subject and role only.
	HistoryActors bool `json:"history_actors,omitempty"`
}

// Manages says whether the role carries the management of another role's
// members: the bare permission, or the permission narrowed to that role or
// to every role. No role is named by an invitation that only brings a
// colleague into an organisation, and only the bare permission covers it.
func (s *RoleSpec) Manages(role string) bool {
	for _, perm := range s.Permissions {
		if perm == PermMembers || (role != "" && (perm == membersOn+"*" || perm == membersOn+role)) {
			return true
		}
	}
	return false
}

// Model is a register's whole role model.
type Model struct {
	roles  map[string]*RoleSpec
	byRole map[string][]string // identity-provider role → register roles
}

// NewModel builds the lookup tables and checks the declarations are
// coherent.
func NewModel(specs []RoleSpec) (*Model, error) {
	m := &Model{roles: map[string]*RoleSpec{}, byRole: map[string][]string{}}
	for i := range specs {
		s := specs[i]
		if s.Name == "" {
			return nil, fmt.Errorf("roles: a role has no name")
		}
		if _, dup := m.roles[s.Name]; dup {
			return nil, fmt.Errorf("roles: %q is declared twice", s.Name)
		}
		m.roles[s.Name] = &s
		for _, r := range s.OIDCRoles {
			m.byRole[r] = append(m.byRole[r], s.Name)
		}
	}
	for _, s := range m.roles {
		for _, other := range s.IncompatibleWith {
			if _, ok := m.roles[other]; !ok {
				return nil, fmt.Errorf("roles: %q is declared incompatible with unknown role %q", s.Name, other)
			}
		}
		for _, perm := range s.Permissions {
			if named, ok := strings.CutPrefix(perm, membersOn); ok && named != "*" {
				if _, known := m.roles[named]; !known {
					return nil, fmt.Errorf("roles: %q manages the members of unknown role %q", s.Name, named)
				}
			}
		}
	}
	return m, nil
}

// Roles lists the declared roles in name order.
func (m *Model) Roles() []*RoleSpec {
	out := make([]*RoleSpec, 0, len(m.roles))
	for _, s := range m.roles {
		out = append(out, s)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

// Role returns one role spec.
func (m *Model) Role(name string) *RoleSpec { return m.roles[name] }

// Principal is an authenticated caller resolved against the role model.
type Principal struct {
	Sub     string   `json:"sub"`
	Display string   `json:"display,omitempty"`
	Email   string   `json:"email,omitempty"`
	Tenant  string   `json:"tenant"`
	Roles   []string `json:"roles"`
	// Acting is the role the caller is acting under for this request.
	Acting string `json:"acting_role"`
	// PII reports whether any held role clears the caller to see
	// personal data in the clear.
	PII bool `json:"pii"`
	// Approval is the operation approval the request carries, verified
	// against the identity provider; nil when it carries none.
	Approval *Approval `json:"-"`

	perms map[string]bool
	// Level is the access level the caller holds in their organisation,
	// when one narrows what its roles give them.
	Level string `json:"level,omitempty"`

	// acting is the role the caller acts under: a narrowed members
	// permission counts only under the role that carries it.
	acting *RoleSpec
	// levelTitle, withheld and withheldFrom are the level's title, its
	// deny list and the roles it applies to: the title names the level in
	// a refusal, and all three resolve the same person under another role.
	levelTitle             string
	withheld, withheldFrom []string
}

// ErrNoRole is returned for a caller who is who they say they are and
// holds no role here. It is a different answer from "not authenticated":
// the person can be told to ask for access, or to open an invitation.
var ErrNoRole = errors.New("no register role: the caller holds none of this register's roles")

// Resolve maps a verified identity onto the role model. A role is held
// either because the identity provider says so (a token role the pack
// maps) or because this register granted it to the subject. The
// requested acting role, when given, must be one the caller actually
// holds.
func (m *Model) Resolve(id *Identity, tenant, requestedRole string) (*Principal, error) {
	held := map[string]bool{}
	for _, r := range id.Roles {
		for _, name := range m.byRole[r] {
			held[name] = true
		}
	}
	for _, name := range id.Granted {
		if _, ok := m.roles[name]; ok {
			held[name] = true
		}
	}
	if len(held) == 0 {
		return nil, ErrNoRole
	}
	names := make([]string, 0, len(held))
	for name := range held {
		names = append(names, name)
	}
	sort.Strings(names)

	for _, name := range names {
		for _, other := range m.roles[name].IncompatibleWith {
			if held[other] {
				return nil, fmt.Errorf("separation of duties: roles %q and %q may not be held together", name, other)
			}
		}
	}

	acting := requestedRole
	if acting == "" {
		acting = names[0]
	} else if !held[acting] {
		return nil, fmt.Errorf("acting role %q is not held by this caller", acting)
	}

	p := &Principal{
		Sub: id.Sub, Display: id.Display, Email: id.Email,
		Tenant: tenant, Roles: names, Acting: acting,
		perms: map[string]bool{}, acting: m.roles[acting],
	}
	if len(id.Withheld) > 0 && len(id.WithheldFrom) > 0 {
		p.Level, p.levelTitle = id.Level, id.LevelTitle
		if p.levelTitle == "" {
			p.levelTitle = id.Level
		}
		p.withheld = append([]string(nil), id.Withheld...)
		p.withheldFrom = append([]string(nil), id.WithheldFrom...)
	}
	if p.Display == "" {
		p.Display = id.Sub
	}
	for _, name := range names {
		spec := m.roles[name]
		if spec.PII {
			p.PII = true
		}
		for _, perm := range p.permissionsOf(spec) {
			p.perms[perm] = true
		}
	}
	// What the acting role carries is narrowed the same way, so a level
	// that takes away managing members takes it away under every role.
	if p.acting != nil && slices.Contains(p.withheldFrom, p.acting.Name) {
		narrowed := *p.acting
		narrowed.Permissions = p.permissionsOf(p.acting)
		p.acting = &narrowed
	}
	return p, nil
}

// permissionsOf is what a role gives this caller: all of its permissions,
// less those the caller's level withholds when they hold the role only
// through their organisation.
func (p *Principal) permissionsOf(spec *RoleSpec) []string {
	if !slices.Contains(p.withheldFrom, spec.Name) {
		return spec.Permissions
	}
	out := make([]string, 0, len(spec.Permissions))
	for _, perm := range spec.Permissions {
		if !Denies(p.withheld, perm) {
			out = append(out, perm)
		}
	}
	return out
}

// Withholds says whether the caller's level takes away something that is
// not a permission, such as DenyInvite. Like a permission, it is taken
// away only under a role the level narrows: acting under a role held in
// person or by appointment, the caller keeps it.
func (p *Principal) Withholds(what string) bool {
	return slices.Contains(p.withheld, what) && slices.Contains(p.withheldFrom, p.Acting)
}

// WithholdsInPerson says whether the caller's level takes away an act
// they do as themselves, whatever role they act under: answering a
// two-party proposal as its named counterparty.
func (p *Principal) WithholdsInPerson(what string) bool {
	return len(p.withheldFrom) > 0 && slices.Contains(p.withheld, what)
}

// Narrowing puts on an identity the level this principal was resolved
// with, to resolve the same person under another role.
func (p *Principal) Narrowing(id *Identity) {
	id.Level, id.LevelTitle, id.Withheld, id.WithheldFrom = p.Level, p.levelTitle, p.withheld, p.withheldFrom
}

// Refusal says why the caller may not do something: the acting role, and
// the access level when one narrows it.
func (p *Principal) Refusal() string {
	if p.Level == "" {
		return p.Acting
	}
	return fmt.Sprintf("%s, at access level %s,", p.Acting, p.levelTitle)
}

// Can reports whether the principal holds a bare permission.
func (p *Principal) Can(perm string) bool { return p.perms[perm] }

// Grant adds a permission to a principal the process constructed for
// itself. It is not reachable from a request: Resolve builds every
// principal that comes from a token, and it grants only what the role
// model declares.
func (p *Principal) Grant(perms ...string) {
	if p.perms == nil {
		p.perms = map[string]bool{}
	}
	for _, perm := range perms {
		p.perms[perm] = true
	}
}

// CanOn reports whether the principal holds a permission over a named
// scope, e.g. CanOn("propose", "ownership_transfer").
func (p *Principal) CanOn(perm, scope string) bool {
	return p.perms[perm] || p.perms[perm+":*"] || p.perms[perm+":"+scope]
}

// ManagesRole says whether the principal may manage the members of a role:
// with the bare permission, from any role held, or with the permission
// narrowed to that role, under the role that carries it.
func (p *Principal) ManagesRole(role string) bool {
	return p.Can(PermMembers) || (p.acting != nil && p.acting.Manages(role))
}

// ManagesSomeRole says whether the principal may manage the members of at
// least one role.
func (p *Principal) ManagesSomeRole() bool {
	if p.Can(PermMembers) {
		return true
	}
	if p.acting != nil {
		for _, perm := range p.acting.Permissions {
			if strings.HasPrefix(perm, membersOn) {
				return true
			}
		}
	}
	return false
}

// Permissions lists the principal's permissions in a stable order.
func (p *Principal) Permissions() []string {
	out := make([]string, 0, len(p.perms))
	for perm := range p.perms {
		out = append(out, perm)
	}
	sort.Strings(out)
	return out
}

// Describe renders the principal for a log line.
func (p *Principal) Describe() string {
	return fmt.Sprintf("%s as %s (%s)", p.Sub, p.Acting, strings.Join(p.Roles, ","))
}
