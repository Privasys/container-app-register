// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE.

package register_test

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/Privasys/container-app-register/internal/auth"
	"github.com/Privasys/container-app-register/internal/model"
	"github.com/Privasys/container-app-register/internal/pack"
	"github.com/Privasys/container-app-register/internal/register"
)

// The organisations pack with access levels: Read only takes away every
// act (proposing, deciding, inviting, importing, uploading, answering as
// a counterparty); Read and write takes nothing away; No liens narrows
// only the insurer, which may be held in person too.
func carPackWithLevels(t *testing.T, defaultLevel string) []byte {
	return carPackWithLevelsAnd(t, defaultLevel, nil)
}

func carPackWithLevelsAnd(t *testing.T, defaultLevel string, more []any) []byte {
	t.Helper()
	var doc map[string]any
	if err := json.Unmarshal(carPackWithOrganisations(t), &doc); err != nil {
		t.Fatal(err)
	}
	orgs := doc["organisations"].(map[string]any)
	orgs["levels"] = append([]any{
		map[string]any{"name": "read_only", "title": "Read only", "deny": []any{"propose", "approve", "members", "invite", "import", "upload", "accept"}},
		map[string]any{"name": "read_write", "title": "Read and write", "deny": []any{}},
		map[string]any{"name": "no_liens", "title": "No liens", "organisation_roles": []any{"insurer"}, "deny": []any{"read:lien"}},
	}, more...)
	src := map[string]any{}
	for k, v := range vehicleSource {
		src[k] = v
	}
	src["import_roles"] = []any{"police"}
	doc["sources"] = []any{src}
	if defaultLevel != "" {
		orgs["default_level"] = defaultLevel
	}
	doc["invitations"] = []any{map[string]any{"inviter": "police", "role": "police", "class": "owner"}}
	out, _ := json.Marshal(doc)
	return out
}

// as resolves a person the way a request does: the roles the register
// holds for them, narrowed by their level.
func asMember(t *testing.T, h *harness, sub, role string) *auth.Principal {
	t.Helper()
	id := &auth.Identity{Sub: sub, Display: sub}
	if err := h.reg.FillIdentity("gov", id); err != nil {
		t.Fatal(err)
	}
	p, err := h.reg.Pack().Model().Resolve(id, "gov", role)
	if err != nil {
		t.Fatalf("resolve %s: %v", sub, err)
	}
	return p
}

func flagStolen(h *harness, p *auth.Principal) error {
	h.tick()
	_, err := h.reg.Propose(p, "flag_stolen", register.ProposeRequest{
		ObjectID: h.vehicleByVIN("WVWZZZ1JZXW000001"),
		Payload:  map[string]any{"report_reference": "PR-1"},
	})
	return err
}

func TestAccessLevels(t *testing.T) {
	h := newHarnessWith(t, t.TempDir(), carPackWithLevels(t, ""))
	recordOrganisations(t, h, "ORG-NORTH")
	join(t, h, "operator-1", "sub-admin", register.InviteRequest{Role: "police", Organisation: "ORG-NORTH"})
	join(t, h, "operator-1", "sub-old", register.InviteRequest{Organisation: "ORG-NORTH"})
	join(t, h, "operator-1", "sub-ro", register.InviteRequest{Organisation: "ORG-NORTH", Level: "read_only"})

	// 1. A colleague at Read only reads, and every proposal is refused
	// with a message naming the level.
	ro := asMember(t, h, "sub-ro", "police")
	if ro.Level != "read_only" || ro.CanOn(auth.PermPropose, "flag_stolen") || ro.CanOn(auth.PermApprove, "flag_stolen") {
		t.Fatalf("read only resolves to level %q with %v", ro.Level, ro.Permissions())
	}
	if !ro.CanOn(auth.PermRead, "vehicle") {
		t.Errorf("read only cannot read: %v", ro.Permissions())
	}
	if err := flagStolen(h, ro); err == nil || !strings.Contains(err.Error(), "at access level Read only") {
		t.Errorf("a read only proposal: %v", err)
	}
	if _, _, err := h.reg.Invite(ro, register.InviteRequest{Organisation: "ORG-NORTH", Role: "police"}); err == nil {
		t.Error("a read only colleague invited someone through the pack's invitation rule")
	}
	if affs, _ := h.reg.Affiliations("gov", "sub-ro"); len(affs) != 1 || affs[0].Level != "read_only" {
		t.Errorf("the affiliation says %+v", affs)
	}

	// 3. A colleague who is not an administrator cannot change a level.
	h.tick()
	if _, err := h.reg.SetOrganisationLevel(asMember(t, h, "sub-old", "police"), "ORG-NORTH", "sub-ro", "read_write", ""); err == nil {
		t.Error("a colleague who is not an administrator changed a level")
	}

	// 2. An administrator raises them to Read and write; their next request
	// can propose, and the change is a transaction naming who made it.
	h.tick()
	txn, err := h.reg.SetOrganisationLevel(asMember(t, h, "sub-admin", "police"), "ORG-NORTH", "sub-ro", "read_write", "Trained")
	if err != nil {
		t.Fatal(err)
	}
	if txn.Envelope.Kind != model.KindAffiliationLevel || txn.Envelope.Author.Sub != "sub-admin" ||
		!strings.HasPrefix(txn.Envelope.Message, "Read and write") {
		t.Errorf("the change is %+v", txn.Envelope)
	}
	rw := asMember(t, h, "sub-ro", "police")
	if rw.Level != "" || !rw.CanOn(auth.PermPropose, "flag_stolen") {
		t.Errorf("read and write resolves to level %q with %v", rw.Level, rw.Permissions())
	}
	if err := flagStolen(h, rw); err != nil {
		t.Errorf("a read and write proposal: %v", err)
	}

	// 4. A member with no level keeps every permission.
	if old := asMember(t, h, "sub-old", "police"); old.Level != "" || !old.CanOn(auth.PermPropose, "flag_stolen") {
		t.Errorf("a member with no level has %v", old.Permissions())
	}

	// An administrator does whatever their level.
	h.tick()
	if _, err := h.reg.SetOrganisationLevel(asMember(t, h, "sub-admin", "police"), "ORG-NORTH", "sub-admin", "read_only", ""); err != nil {
		t.Fatal(err)
	}
	if admin := asMember(t, h, "sub-admin", "police"); !admin.CanOn(auth.PermPropose, "flag_stolen") {
		t.Errorf("an administrator at read only lost %v", admin.Permissions())
	}

	// Unknown levels are refused; removing one restores everything.
	h.tick()
	if _, err := h.reg.SetOrganisationLevel(asMember(t, h, "sub-admin", "police"), "ORG-NORTH", "sub-old", "no_such", ""); err == nil {
		t.Error("an undeclared level was given")
	}
	if _, err := h.reg.SetOrganisationLevel(asMember(t, h, "sub-admin", "police"), "ORG-NORTH", "sub-ro", "read_only", ""); err != nil {
		t.Fatal(err)
	}
	h.tick()
	if _, err := h.reg.SetOrganisationLevel(asMember(t, h, "sub-admin", "police"), "ORG-NORTH", "sub-ro", "", ""); err != nil {
		t.Fatal(err)
	}
	if back := asMember(t, h, "sub-ro", "police"); back.Level != "" || !back.CanOn(auth.PermPropose, "flag_stolen") {
		t.Errorf("with the level removed: %v", back.Permissions())
	}
}

// A level narrows only roles held through the organisation: a role granted
// in person keeps all it gives.
func TestALevelLeavesRolesHeldInPerson(t *testing.T) {
	h := newHarnessWith(t, t.TempDir(), carPackWithLevels(t, ""))
	recordOrganisations(t, h, "ORG-NORTH")
	join(t, h, "operator-1", "sub-admin", register.InviteRequest{Role: "police", Organisation: "ORG-NORTH"})
	join(t, h, "operator-1", "sub-ro", register.InviteRequest{Organisation: "ORG-NORTH", Level: "read_only"})
	h.tick()
	if _, err := h.reg.GrantRole(h.principal("operator-1", "operator"), "sub-ro", "clerk", "", ""); err != nil {
		t.Fatal(err)
	}
	if police := asMember(t, h, "sub-ro", "police"); police.CanOn(auth.PermPropose, "flag_stolen") {
		t.Error("the organisation's role was not narrowed")
	}
	clerk := asMember(t, h, "sub-ro", "clerk")
	if !clerk.CanOn(auth.PermPropose, "first_registration") {
		t.Errorf("the role held in person was narrowed: %v", clerk.Permissions())
	}
	// Work counts resolve each held role with the same level.
	if _, err := h.reg.WorkCounts(clerk); err != nil {
		t.Fatal(err)
	}
}

// An invitation that names no level gives the pack's default; the
// organisation's first person joins at none.
func TestTheDefaultLevel(t *testing.T) {
	h := newHarnessWith(t, t.TempDir(), carPackWithLevels(t, "read_only"))
	recordOrganisations(t, h, "ORG-NORTH")
	h.tick()
	if _, _, err := h.reg.Invite(h.principal("operator-1", "operator"),
		register.InviteRequest{Role: "police", Organisation: "ORG-NORTH", Level: "read_only"}); err == nil {
		t.Error("the first person was invited at a level")
	}
	join(t, h, "operator-1", "sub-admin", register.InviteRequest{Role: "police", Organisation: "ORG-NORTH"})
	join(t, h, "sub-admin", "sub-new", register.InviteRequest{Organisation: "ORG-NORTH"})
	if admin := asMember(t, h, "sub-admin", "police"); admin.Level != "" {
		t.Errorf("the first person joined at %q", admin.Level)
	}
	if colleague := asMember(t, h, "sub-new", "police"); colleague.Level != "read_only" {
		t.Errorf("a colleague invited at no level joined at %q", colleague.Level)
	}
	h.tick()
	if _, _, err := h.reg.Invite(h.principal("operator-1", "operator"),
		register.InviteRequest{Role: "clerk", Level: "read_only"}); err == nil {
		t.Error("a level was given outside an organisation")
	}
}

func TestAPackDeclaresLevelsItCanApply(t *testing.T) {
	load := func(levels []any, def string) error {
		var doc map[string]any
		if err := json.Unmarshal(carPackWithOrganisations(t), &doc); err != nil {
			t.Fatal(err)
		}
		orgs := doc["organisations"].(map[string]any)
		orgs["levels"] = levels
		if def != "" {
			orgs["default_level"] = def
		}
		out, _ := json.Marshal(doc)
		_, err := pack.Load(out)
		return err
	}
	ok := []any{map[string]any{"name": "read_only", "title": "Read only", "deny": []any{"propose"}}}
	if err := load(ok, "read_only"); err != nil {
		t.Errorf("a plain level refused: %v", err)
	}
	if err := load(ok, "nope"); err == nil {
		t.Error("an undeclared default level loaded")
	}
	if err := load(append(ok, ok[0]), ""); err == nil {
		t.Error("a level declared twice loaded")
	}
	if err := load([]any{map[string]any{"name": "x", "title": "X", "organisation_roles": []any{"clerk"}, "deny": []any{"propose"}}}, ""); err == nil {
		t.Error("a level narrowing a role held in person loaded")
	}
	if err := load([]any{map[string]any{"name": "x", "title": "", "deny": []any{"propose"}}}, ""); err == nil {
		t.Error("a level with no title loaded")
	}
	// Every entry must take something away: an act, or a verb a role grants.
	for _, deny := range []string{"porpose", "Approve", "invites", "accepts", "fly:vehicle"} {
		if err := load([]any{map[string]any{"name": "x", "title": "X", "deny": []any{deny}}}, ""); err == nil {
			t.Errorf("a level denying %q loaded", deny)
		}
	}
	if err := load([]any{map[string]any{"name": "x", "title": "X", "deny": []any{"accept", "upload", "read:*", "proofs"}}}, ""); err != nil {
		t.Errorf("a level denying acts and granted verbs refused: %v", err)
	}
}

// Only an administrator of the organisation, or whoever manages the
// register's members, chooses the level a newcomer joins at; anyone else
// who may invite names none, and the newcomer joins at the default.
func TestOnlyAnAdministratorChoosesANewcomersLevel(t *testing.T) {
	h := newHarnessWith(t, t.TempDir(), carPackWithLevels(t, "read_only"))
	recordOrganisations(t, h, "ORG-NORTH")
	join(t, h, "operator-1", "sub-admin", register.InviteRequest{Role: "police", Organisation: "ORG-NORTH"})
	join(t, h, "operator-1", "sub-rw", register.InviteRequest{Organisation: "ORG-NORTH", Level: "read_write"})

	rw := asMember(t, h, "sub-rw", "police")
	h.tick()
	if _, _, err := h.reg.Invite(rw, register.InviteRequest{Organisation: "ORG-NORTH", Role: "police", Level: "read_write"}); err == nil ||
		!strings.Contains(err.Error(), "may not choose the access level") {
		t.Fatalf("a colleague who does not administer chose a level: %v", err)
	}
	join(t, h, "sub-rw", "sub-new", register.InviteRequest{Organisation: "ORG-NORTH", Role: "police"})
	if p := asMember(t, h, "sub-new", "police"); p.Level != "read_only" {
		t.Errorf("a colleague's invitee joined at %q, not the default", p.Level)
	}
	join(t, h, "sub-admin", "sub-chosen", register.InviteRequest{Organisation: "ORG-NORTH", Role: "police", Level: "read_write"})
	if p := asMember(t, h, "sub-chosen", "police"); p.Level != "" || !p.CanOn(auth.PermPropose, "flag_stolen") {
		t.Errorf("the administrator's choice did not hold: %q %v", p.Level, p.Permissions())
	}
}

// Someone at Read only takes part in nothing: not even answering, as the
// named buyer, a transfer offered to them. Import and upload are refused
// too; a role held in person keeps them.
func TestReadOnlyTakesPartInNothing(t *testing.T) {
	h := newHarnessWith(t, t.TempDir(), carPackWithLevels(t, ""))
	recordOrganisations(t, h, "ORG-NORTH")
	join(t, h, "operator-1", "sub-admin", register.InviteRequest{Role: "police", Organisation: "ORG-NORTH"})
	join(t, h, "operator-1", "sub-ro", register.InviteRequest{Organisation: "ORG-NORTH", Level: "read_only"})
	ro := asMember(t, h, "sub-ro", "police")

	h.tick()
	out, err := h.reg.Propose(h.principal("alice", "citizen"), "ownership_transfer", register.ProposeRequest{
		ObjectID: h.vehicleByVIN("WVWZZZ1JZXW000001"),
		Payload: map[string]any{
			"buyer_id": h.ownerByReference("PTY-0002"), "buyer_sub": "sub-ro", "buyer_reference": "PTY-0002",
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, accept := range []bool{true, false} {
		h.tick()
		if _, err := h.reg.Accept(ro, out.Task.ID, accept, ""); err == nil || !strings.Contains(err.Error(), "Read only") {
			t.Errorf("a read only buyer answered %v: %v", accept, err)
		}
	}

	if _, _, err := h.reg.ImportFromSource(ro, "vehicle_registry", "WVWZZZ1JZXW000777", vehicleDoc()); err == nil ||
		!strings.Contains(err.Error(), "Read only") {
		t.Errorf("a read only member imported: %v", err)
	}
	if !ro.Withholds(auth.DenyUpload) || !ro.Withholds(auth.DenyImport) {
		t.Error("read only, acting as police, keeps uploading or importing")
	}

	// A role granted in person keeps the acts: acting as clerk, the same
	// person uploads.
	h.tick()
	if _, err := h.reg.GrantRole(h.principal("operator-1", "operator"), "sub-ro", "clerk", "", ""); err != nil {
		t.Fatal(err)
	}
	if clerk := asMember(t, h, "sub-ro", "clerk"); clerk.Withholds(auth.DenyUpload) {
		t.Error("acting under a role held in person, read only still withholds uploading")
	}

	// Raised to Read and write, they answer.
	h.tick()
	if _, err := h.reg.SetOrganisationLevel(asMember(t, h, "sub-admin", "police"), "ORG-NORTH", "sub-ro", "read_write", ""); err != nil {
		t.Fatal(err)
	}
	h.tick()
	if _, err := h.reg.Accept(asMember(t, h, "sub-ro", "police"), out.Task.ID, true, "agreed"); err != nil {
		t.Errorf("at read and write, the buyer could not answer: %v", err)
	}
}

// A role the organisation holds that the person also holds in person is
// not narrowed: the person keeps it whole.
func TestALevelLeavesARoleAlsoHeldInPerson(t *testing.T) {
	h := newHarnessWith(t, t.TempDir(), carPackWithLevels(t, ""))
	recordOrganisations(t, h, "ORG-COVER")
	join(t, h, "operator-1", "sub-cover-admin", register.InviteRequest{Role: "insurer", Organisation: "ORG-COVER"})
	join(t, h, "operator-1", "sub-cover", register.InviteRequest{Organisation: "ORG-COVER", Level: "no_liens"})
	if p := asMember(t, h, "sub-cover", "insurer"); p.CanOn(auth.PermRead, "lien") || p.Level != "no_liens" {
		t.Fatalf("no liens did not narrow the insurer: %q %v", p.Level, p.Permissions())
	}
	h.tick()
	if _, err := h.reg.GrantRole(h.principal("operator-1", "operator"), "sub-own", "insurer", "", ""); err != nil {
		t.Fatal(err)
	}
	join(t, h, "operator-1", "sub-own", register.InviteRequest{Organisation: "ORG-COVER", Level: "no_liens"})
	if p := asMember(t, h, "sub-own", "insurer"); !p.CanOn(auth.PermRead, "lien") {
		t.Errorf("the insurer, held in person too, was narrowed: %v", p.Permissions())
	}
}

// A level the pack no longer declares fails closed: its holders keep
// nothing their organisation's roles give until they are given another.
func TestALevelThePackDropsFailsClosed(t *testing.T) {
	dir := t.TempDir()
	retired := map[string]any{"name": "retired", "title": "Retired", "deny": []any{"approve"}}
	h := newHarnessWith(t, dir, carPackWithLevelsAnd(t, "", []any{retired}))
	recordOrganisations(t, h, "ORG-NORTH")
	join(t, h, "operator-1", "sub-admin", register.InviteRequest{Role: "police", Organisation: "ORG-NORTH"})
	join(t, h, "operator-1", "sub-old", register.InviteRequest{Organisation: "ORG-NORTH", Level: "retired"})
	if p := asMember(t, h, "sub-old", "police"); !p.CanOn(auth.PermPropose, "flag_stolen") {
		t.Fatalf("retired took away more than approving: %v", p.Permissions())
	}
	h.reg.Store().Close()

	h = newHarnessWith(t, dir, carPackWithLevels(t, ""))
	p := asMember(t, h, "sub-old", "police")
	if p.CanOn(auth.PermPropose, "flag_stolen") || p.CanOn(auth.PermRead, "vehicle") || !p.Withholds(auth.DenyInvite) || p.Level != "retired" {
		t.Errorf("an undeclared level left %q with %v", p.Level, p.Permissions())
	}
	h.tick()
	if _, err := h.reg.SetOrganisationLevel(asMember(t, h, "sub-admin", "police"), "ORG-NORTH", "sub-old", "read_write", ""); err != nil {
		t.Fatal(err)
	}
	if p := asMember(t, h, "sub-old", "police"); !p.CanOn(auth.PermPropose, "flag_stolen") {
		t.Errorf("given a declared level, still narrowed: %v", p.Permissions())
	}
}
