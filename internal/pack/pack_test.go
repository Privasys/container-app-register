// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE.

package pack_test

import (
	"os"
	"strings"
	"testing"

	"github.com/Privasys/container-app-register/internal/pack"
)

// A projection may not shadow the columns every query table carries on
// its own; the loader says which property to rename.
func TestProjectedColumnsCannotShadowTheQueryTable(t *testing.T) {
	doc, err := os.ReadFile("../../packs/car-register/pack.json")
	if err != nil {
		t.Fatal(err)
	}
	const colour = `"colour": { "type": "string", "maxLength": 32, "x-register": { "queryable": true } }`
	if !strings.Contains(string(doc), colour) {
		t.Fatal("the fixture no longer declares colour as the test expects")
	}
	for _, reserved := range []string{"status", "tenant", "object_id", "updated_at"} {
		bad := strings.Replace(string(doc), colour,
			`"colour": { "type": "string", "maxLength": 32, "x-register": { "queryable": true, "column": "`+reserved+`" } }`, 1)
		_, err := pack.Load([]byte(bad))
		want := `class "vehicle" property "colour" projects to column "` + reserved + `", which the query table reserves`
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("column %s: err = %v, want %q", reserved, err, want)
		}
	}
	if _, err := pack.Load(doc); err != nil {
		t.Fatalf("the unmodified pack must load: %v", err)
	}
}

// A workflow may name the properties its drafts show in the list of drafts:
// only properties of its class, and none that is personal data.
func TestDraftListFieldsAreDeclaredAndNotPersonal(t *testing.T) {
	doc, err := os.ReadFile("../../packs/car-register/pack.json")
	if err != nil {
		t.Fatal(err)
	}
	const anchor = `"message": "Register owner {{payload.reference}}",`
	if !strings.Contains(string(doc), anchor) {
		t.Fatal("the fixture no longer declares register_owner as the test expects")
	}
	with := func(fields string) []byte {
		return []byte(strings.Replace(string(doc), anchor, anchor+` "draft_list_fields": `+fields+`,`, 1))
	}
	for fields, want := range map[string]string{
		`["reference", "colour"]`: `workflow "register_owner" lists draft field "colour", which class "owner" does not declare`,
		`["reference", "name"]`:   `workflow "register_owner" lists draft field "name", which is personal data`,
		`["kind", "kind"]`:        `workflow "register_owner" lists draft field "kind" twice`,
	} {
		_, err := pack.Load(with(fields))
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: err = %v, want %q", fields, err, want)
		}
	}
	p, err := pack.Load(with(`["reference", "kind"]`))
	if err != nil {
		t.Fatalf("a good list must load: %v", err)
	}
	if got := p.Workflow("register_owner").DraftListFields; len(got) != 2 || got[0] != "reference" || got[1] != "kind" {
		t.Errorf("the fields loaded as %v", got)
	}
}
