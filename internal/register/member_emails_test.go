// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE.

package register_test

import (
	"encoding/json"
	"testing"

	"github.com/Privasys/container-app-register/internal/register"
)

// carPackWithMemberEmails is carPackWithPeopleReaders with the office
// cleared for personal data and given member_emails, and with
// organisations.member_emails set as show says.
func carPackWithMemberEmails(t *testing.T, show bool) []byte {
	t.Helper()
	var doc map[string]any
	if err := json.Unmarshal(carPackWithPeopleReaders(t), &doc); err != nil {
		t.Fatal(err)
	}
	for _, r := range doc["roles"].([]any) {
		if role := r.(map[string]any); role["name"] == "office" {
			role["pii"] = true
			role["permissions"] = []any{"organisation_members", "member_emails"}
		}
	}
	doc["organisations"].(map[string]any)["member_emails"] = show
	out, _ := json.Marshal(doc)
	return out
}

func emailsOn(t *testing.T, h *harness, sub, role, organisation string) map[string]string {
	t.Helper()
	got, err := h.reg.OrganisationMembers(h.principal(sub, role), organisation)
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]string{}
	for _, m := range got {
		if m.Email != "" {
			out[m.Sub] = m.Email
		}
	}
	return out
}

// With organisations.member_emails, the members list shows each joined
// person's profile email to the organisation's administrators and to a role
// with member_emails, both cleared for personal data; not to a colleague
// who is not an administrator. Without it, to no one. Erasing the profile
// removes the email from the list.
func TestMembersListShowsProfileEmailsWhereThePackSays(t *testing.T) {
	for _, show := range []bool{false, true} {
		h := newHarnessWith(t, t.TempDir(), carPackWithMemberEmails(t, show))
		recordOrganisations(t, h, "ORG-NORTH")
		join(t, h, "operator-1", "sub-north-1", register.InviteRequest{Role: "police", Organisation: "ORG-NORTH"})
		join(t, h, "sub-north-1", "sub-north-2", register.InviteRequest{Organisation: "ORG-NORTH"})
		for _, sub := range []string{"sub-north-1", "sub-north-2"} {
			if _, err := h.reg.SeeIdentity(sub, sub+"@example.invalid", sub); err != nil {
				t.Fatal(err)
			}
		}
		admin := emailsOn(t, h, "sub-north-1", "police", "ORG-NORTH")
		office := emailsOn(t, h, "office-1", "office", "ORG-NORTH")
		colleague := emailsOn(t, h, "sub-north-2", "police", "ORG-NORTH")
		want := 0
		if show {
			want = 2
		}
		if len(admin) != want || len(office) != want || admin["sub-north-2"] != office["sub-north-2"] {
			t.Errorf("member_emails %v: the administrator reads %v, the office %v", show, admin, office)
		}
		if show && admin["sub-north-2"] != "sub-north-2@example.invalid" {
			t.Errorf("the administrator reads %v", admin)
		}
		if len(colleague) != 0 {
			t.Errorf("member_emails %v: a colleague reads %v", show, colleague)
		}
		if !show {
			continue
		}
		h.tick()
		if _, err := h.reg.EraseProfile(h.principal("dpo-1", "dpo"), "sub-north-2", "Asked for."); err != nil {
			t.Fatal(err)
		}
		if got := emailsOn(t, h, "office-1", "office", "ORG-NORTH"); got["sub-north-2"] != "" {
			t.Errorf("an erased profile's email is still listed: %v", got)
		}
	}
}
