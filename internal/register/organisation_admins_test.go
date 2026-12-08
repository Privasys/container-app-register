// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE.

package register_test

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"github.com/Privasys/container-app-register/internal/model"
	"github.com/Privasys/container-app-register/internal/register"
)

// The clerks' pack, with a desk that manages the police and may name an
// organisation's administrator, and one that manages the police and may not.
func carPackWithAdminNaming(t *testing.T) []byte {
	t.Helper()
	var doc map[string]any
	if err := json.Unmarshal(carPackWithClerks(t), &doc); err != nil {
		t.Fatal(err)
	}
	doc["roles"] = append(doc["roles"].([]any),
		map[string]any{"name": "police_desk", "oidc_roles": []any{"register:police_desk"},
			"permissions": []any{"members:police", "organisation_admins"}})
	out, _ := json.Marshal(doc)
	return out
}

func TestTheOfficeNamesAnAdministratorOfAFirmItOversees(t *testing.T) {
	h := newHarnessWith(t, t.TempDir(), carPackWithAdminNaming(t))
	recordOrganisations(t, h, "ORG-NORTH", "ORG-MIXED")
	join(t, h, "operator-1", "sub-north-1", register.InviteRequest{Role: "police", Organisation: "ORG-NORTH"})
	join(t, h, "sub-north-1", "sub-north-2", register.InviteRequest{Organisation: "ORG-NORTH"})
	join(t, h, "operator-1", "sub-mixed-1", register.InviteRequest{Role: "police", Organisation: "ORG-MIXED"})
	join(t, h, "operator-1", "sub-mixed-2", register.InviteRequest{Role: "insurer", Organisation: "ORG-MIXED"})
	desk := h.principal("desk-1", "police_desk")

	// Without organisation_admins, managing the role is not enough: this is
	// the register's answer while the pack does not grant it.
	h.tick()
	_, err := h.reg.SetOrganisationAdmin(h.principal("clerk-1", "senior_clerk"), "ORG-NORTH", "sub-north-2", true, "The administrator has left.")
	refused(t, "a clerk without organisation_admins naming an administrator", err)

	// With it, naming one needs a reason.
	h.tick()
	if _, err := h.reg.SetOrganisationAdmin(desk, "ORG-NORTH", "sub-north-2", true, " "); err == nil || !strings.Contains(err.Error(), "say why") {
		t.Errorf("naming an administrator without a reason: %v", err)
	}
	h.tick()
	txn, err := h.reg.SetOrganisationAdmin(desk, "ORG-NORTH", "sub-north-2", true, "The administrator has stopped answering.")
	if err != nil {
		t.Fatal(err)
	}
	if txn.Envelope.Author.Sub != "desk-1" || !strings.Contains(txn.Envelope.Body(), "stopped answering") ||
		!slices.Contains(txn.Envelope.Refs, model.Ref{Type: model.RefRelates, Target: "organisation:ORG-NORTH"}) {
		t.Errorf("recorded as %+v", txn.Envelope)
	}
	affs, _ := h.reg.Affiliations("gov", "sub-north-2")
	if len(affs) != 1 || !affs[0].Admin {
		t.Errorf("the person named is %+v", affs)
	}

	// Naming is all it gives: not standing one down, not reading or
	// removing the organisation's people.
	h.tick()
	_, err = h.reg.SetOrganisationAdmin(desk, "ORG-NORTH", "sub-north-1", false, "Testing.")
	refused(t, "the desk standing an administrator down", err)
	h.tick()
	_, err = h.reg.RemoveFromOrganisation(desk, "ORG-NORTH", "sub-north-1", "Testing.")
	refused(t, "the desk removing a person", err)

	// Nor in an organisation holding a role it does not manage.
	h.tick()
	_, err = h.reg.SetOrganisationAdmin(desk, "ORG-MIXED", "sub-mixed-2", true, "The administrator has left.")
	refused(t, "the desk naming an administrator where it does not manage every role", err)
}

// The reason is one line of the transaction's body, and an organisation that
// holds no role is no overseer's to name an administrator in.
func TestNamingAnAdministratorSaysWhyInOneLine(t *testing.T) {
	h := newHarnessWith(t, t.TempDir(), carPackWithAdminNaming(t))
	recordOrganisations(t, h, "ORG-NORTH", "ORG-BARE")
	join(t, h, "operator-1", "sub-north-1", register.InviteRequest{Role: "police", Organisation: "ORG-NORTH"})
	join(t, h, "sub-north-1", "sub-north-2", register.InviteRequest{Organisation: "ORG-NORTH"})
	join(t, h, "operator-1", "sub-bare-1", register.InviteRequest{Organisation: "ORG-BARE"})
	join(t, h, "operator-1", "sub-bare-2", register.InviteRequest{Organisation: "ORG-BARE"})
	desk := h.principal("desk-1", "police_desk")

	h.tick()
	txn, err := h.reg.SetOrganisationAdmin(desk, "ORG-NORTH", "sub-north-2", true, "Gone quiet.\nApproved by the registrar.")
	if err != nil {
		t.Fatal(err)
	}
	if body := txn.Envelope.Body(); body != "Gone quiet. Approved by the registrar." {
		t.Errorf("the transaction's body is %q", body)
	}
	h.tick()
	if _, err := h.reg.SetOrganisationAdmin(desk, "ORG-NORTH", "sub-north-1", true, "Gone\x1b[2J quiet."); err == nil {
		t.Error("a reason with a control character was kept")
	}

	h.tick()
	_, err = h.reg.SetOrganisationAdmin(desk, "ORG-BARE", "sub-bare-2", true, "The administrator has left.")
	refused(t, "the desk naming an administrator in an organisation that holds no role", err)
}
