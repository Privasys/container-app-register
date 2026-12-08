// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE.

package register_test

import (
	"encoding/json"
	"testing"

	"github.com/Privasys/container-app-register/internal/register"
)

func carPackWithOrganisationHistory(t *testing.T, readers string) []byte {
	t.Helper()
	var doc map[string]any
	if err := json.Unmarshal(carPackWithOrganisations(t), &doc); err != nil {
		t.Fatal(err)
	}
	if readers != "" {
		doc["organisations"].(map[string]any)["history"] = readers
	}
	out, _ := json.Marshal(doc)
	return out
}

// An organisation's membership history lists, newest first, its invitation
// by the operator, a colleague invited and joining, and an administrator
// named. The explorer reads any organisation's. The organisation's own
// people read it only as the pack says, and another firm never does.
func TestAnOrganisationsHistory(t *testing.T) {
	for _, readers := range []string{"", "admins", "members"} {
		h := newHarnessWith(t, t.TempDir(), carPackWithOrganisationHistory(t, readers))
		recordOrganisations(t, h, "ORG-NORTH", "ORG-SOUTH")
		join(t, h, "operator-1", "sub-north-1", register.InviteRequest{Role: "police", Organisation: "ORG-NORTH"})
		join(t, h, "sub-north-1", "sub-north-2", register.InviteRequest{Organisation: "ORG-NORTH"})
		join(t, h, "operator-1", "sub-south-1", register.InviteRequest{Role: "police", Organisation: "ORG-SOUTH"})
		h.tick()
		if _, err := h.reg.SetOrganisationAdmin(h.principal("sub-north-1", "police"), "ORG-NORTH", "sub-north-2", true, ""); err != nil {
			t.Fatal(err)
		}
		h.tick()
		if _, err := h.reg.SetOrganisationAdmin(h.principal("sub-north-1", "police"), "ORG-NORTH", "sub-north-2", false, ""); err != nil {
			t.Fatal(err)
		}

		got, err := h.reg.OrganisationHistory(h.principal("dpo-1", "dpo"), "ORG-NORTH", 0, 0)
		if err != nil {
			t.Fatalf("the explorer: %v", err)
		}
		var kinds []string
		for _, e := range got {
			kinds = append(kinds, e.Kind)
			if e.At == 0 || e.Summary == "" || e.Author.Sub == "" {
				t.Errorf("an entry is not laid out: %+v", e)
			}
		}
		want := []string{"affiliation.admin", "affiliation.admin", "invite.redeem", "invite.create", "invite.redeem", "invite.create"}
		if len(kinds) != len(want) {
			t.Fatalf("history kinds %v, want %v", kinds, want)
		}
		for i := range want {
			if kinds[i] != want[i] {
				t.Fatalf("history kinds %v, want %v", kinds, want)
			}
		}
		if got[len(got)-1].Invite == "" {
			t.Error("the invitation entry does not name its invitation")
		}

		_, err = h.reg.OrganisationHistory(h.principal("sub-north-1", "police"), "ORG-NORTH", 0, 0)
		if (readers != "") != (err == nil) {
			t.Errorf("history %q: the administrator reading it: %v", readers, err)
		}
		_, err = h.reg.OrganisationHistory(h.principal("sub-north-2", "police"), "ORG-NORTH", 0, 0)
		if (readers == "members") != (err == nil) {
			t.Errorf("history %q: a colleague reading it: %v", readers, err)
		}
		_, err = h.reg.OrganisationHistory(h.principal("sub-south-1", "police"), "ORG-NORTH", 0, 0)
		refused(t, "another firm reading the history", err)
	}
}
