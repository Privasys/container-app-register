// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE.

package register_test

import (
	"encoding/json"
	"testing"

	"github.com/Privasys/container-app-register/internal/register"
)

// The organisations pack with an office that reads every organisation's
// people and changes none.
func carPackWithPeopleReaders(t *testing.T) []byte {
	t.Helper()
	var doc map[string]any
	if err := json.Unmarshal(carPackWithOrganisations(t), &doc); err != nil {
		t.Fatal(err)
	}
	doc["roles"] = append(doc["roles"].([]any),
		map[string]any{"name": "office", "oidc_roles": []any{"register:office"}, "permissions": []any{"organisation_members"}})
	out, _ := json.Marshal(doc)
	return out
}

func TestAnOrganisationsPeopleAreReadByItsOwnPeople(t *testing.T) {
	h := newHarnessWith(t, t.TempDir(), carPackWithPeopleReaders(t))
	recordOrganisations(t, h, "ORG-NORTH", "ORG-SOUTH")
	join(t, h, "operator-1", "sub-north-1", register.InviteRequest{Role: "police", Organisation: "ORG-NORTH"})
	join(t, h, "sub-north-1", "sub-north-2", register.InviteRequest{Organisation: "ORG-NORTH"})
	join(t, h, "operator-1", "sub-south-1", register.InviteRequest{Role: "police", Organisation: "ORG-SOUTH"})
	if _, err := h.reg.SeeIdentity("sub-north-1", "", "North One"); err != nil {
		t.Fatal(err)
	}

	admin := h.principal("sub-north-1", "police")
	colleague := h.principal("sub-north-2", "police")
	want, err := h.reg.OrganisationMembers(admin, "ORG-NORTH")
	if err != nil || len(want) != 2 {
		t.Fatalf("the administrator lists %+v %v", want, err)
	}

	// A colleague who is not an administrator reads the same list.
	got, err := h.reg.OrganisationMembers(colleague, "ORG-NORTH")
	if err != nil {
		t.Fatalf("a colleague reading their organisation: %v", err)
	}
	gotJSON, _ := json.Marshal(got)
	wantJSON, _ := json.Marshal(want)
	if string(gotJSON) != string(wantJSON) {
		t.Errorf("a colleague reads\n%s\nthe administrator\n%s", gotJSON, wantJSON)
	}

	// Reading is all it gives.
	h.tick()
	_, err = h.reg.SetOrganisationAdmin(colleague, "ORG-NORTH", "sub-north-2", true)
	refused(t, "a colleague naming an administrator", err)
	_, err = h.reg.RemoveFromOrganisation(colleague, "ORG-NORTH", "sub-north-1", "Testing.")
	refused(t, "a colleague removing a person", err)

	// Another organisation's people are not theirs to read.
	_, err = h.reg.OrganisationMembers(colleague, "ORG-SOUTH")
	refused(t, "a member of one organisation reading another's", err)
	_, err = h.reg.OrganisationMembers(h.principal("sub-south-1", "police"), "ORG-NORTH")
	refused(t, "an administrator of one organisation reading another's", err)

	// A role with organisation_members reads every organisation, and changes
	// none of them.
	office := h.principal("office-1", "office")
	for _, key := range []string{"ORG-NORTH", "ORG-SOUTH"} {
		if people, err := h.reg.OrganisationMembers(office, key); err != nil || len(people) == 0 {
			t.Errorf("the office reading %s: %+v %v", key, people, err)
		}
	}
	h.tick()
	_, err = h.reg.SetOrganisationAdmin(office, "ORG-NORTH", "sub-north-2", true)
	refused(t, "the office naming an administrator", err)

	// A role without it, and outside the organisation, is refused.
	_, err = h.reg.OrganisationMembers(h.principal("insurer-1", "insurer"), "ORG-NORTH")
	refused(t, "a stranger reading an organisation's people", err)
}
