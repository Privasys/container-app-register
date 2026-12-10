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

// The organisations pack with two access levels: Read only takes away
// proposing, deciding and inviting; Read and write takes nothing away.
func carPackWithLevels(t *testing.T, defaultLevel string) []byte {
	t.Helper()
	var doc map[string]any
	if err := json.Unmarshal(carPackWithOrganisations(t), &doc); err != nil {
		t.Fatal(err)
	}
	orgs := doc["organisations"].(map[string]any)
	orgs["levels"] = []any{
		map[string]any{"name": "read_only", "title": "Read only", "deny": []any{"propose", "approve", "members", "invite", "import", "upload"}},
		map[string]any{"name": "read_write", "title": "Read and write", "deny": []any{}},
	}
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
	if err := flagStolen(h, ro); err == nil || !strings.Contains(err.Error(), "read_only") {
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
}
