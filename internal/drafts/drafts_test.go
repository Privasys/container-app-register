// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE.

package drafts

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestADraftIsSavedByRevisionAndBelongsToItsOwner(t *testing.T) {
	dir := t.TempDir()
	s, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	d, err := s.Create("gov", "dealer-0001", "sub-ana", "register_vehicle", "Blue Golf", "1.0.0", map[string]any{"model": "Golf"})
	if err != nil || d.Revision != 1 {
		t.Fatalf("create: %+v %v", d, err)
	}

	// A colleague of the same owner carries on; a stale writer is refused.
	saved, err := s.Save("gov", "dealer-0001", "sub-rhys", d.ID, 1, "Blue Golf", map[string]any{"model": "Golf GTI"}, nil)
	if err != nil || saved.Revision != 2 || saved.UpdatedBy != "sub-rhys" {
		t.Fatalf("save: %+v %v", saved, err)
	}
	if _, err := s.Save("gov", "dealer-0001", "sub-ana", d.ID, 1, "x", nil, nil); !errors.Is(err, ErrConflict) {
		t.Errorf("a stale save: %v", err)
	}

	// Another owner cannot see it, even with its id.
	if _, err := s.Get("gov", "dealer-0002", d.ID); !errors.Is(err, ErrNotFound) {
		t.Errorf("another firm read the draft: %v", err)
	}
	if list, _ := s.List("gov", "dealer-0002", nil); len(list) != 0 {
		t.Errorf("another firm lists %d drafts", len(list))
	}
	list, err := s.List("gov", "dealer-0001", nil)
	if err != nil || len(list) != 1 || list[0].Payload != nil || len(list[0].Summary) != 0 {
		t.Fatalf("list: %+v %v", list, err)
	}

	// Nothing identifying is written in a file name.
	_ = filepath.Walk(dir, func(path string, info os.FileInfo, err error) error {
		if strings.Contains(path, "dealer-0001") || strings.Contains(path, "sub-") {
			t.Errorf("a path names its owner: %s", path)
		}
		return nil
	})

	if err := s.Delete("gov", "dealer-0001", d.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Get("gov", "dealer-0001", d.ID); !errors.Is(err, ErrNotFound) {
		t.Errorf("a deleted draft: %v", err)
	}
	if _, err := s.Get("gov", "dealer-0001", "../../etc/passwd"); !errors.Is(err, ErrNotFound) {
		t.Errorf("a path as an id: %v", err)
	}
}

// The list shows the payload properties the workflow names, and nothing
// else of the payload; a draft without them has an empty summary.
func TestTheListSummarisesOnlyTheNamedFields(t *testing.T) {
	s, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Create("gov", "firm", "sub-ana", "register_vehicle", "Blue Golf", "1.0.0",
		map[string]any{"vin": "WVWZZZ1KZAW000001", "model": "Golf", "owner_name": "Ana North"}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Create("gov", "firm", "sub-ana", "register_vehicle", "Empty", "1.0.0", map[string]any{"model": "Polo"}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Create("gov", "firm", "sub-ana", "flag_stolen", "Stolen", "1.0.0", map[string]any{"vin": "WVWZZZ1KZAW000002"}); err != nil {
		t.Fatal(err)
	}
	fields := func(workflow string) []string {
		if workflow == "register_vehicle" {
			return []string{"vin", "plate"}
		}
		return nil
	}
	list, err := s.List("gov", "firm", fields)
	if err != nil || len(list) != 3 {
		t.Fatalf("list: %+v %v", list, err)
	}
	for _, d := range list {
		if d.Payload != nil || d.Summary == nil {
			t.Errorf("%s: payload %v, summary %v", d.Title, d.Payload, d.Summary)
		}
		switch d.Title {
		case "Blue Golf":
			if len(d.Summary) != 1 || d.Summary["vin"] != "WVWZZZ1KZAW000001" {
				t.Errorf("the summary is %v", d.Summary)
			}
		default:
			if len(d.Summary) != 0 {
				t.Errorf("%s: the summary is %v", d.Title, d.Summary)
			}
		}
	}
	got, err := s.Get("gov", "firm", list[0].ID)
	if err != nil || got.Summary != nil || got.Payload == nil {
		t.Errorf("a draft read in full: %+v %v", got, err)
	}
}

// A summary carries an envelope's value and leaves out a long text.
func TestTheSummaryCarriesShortSingleValues(t *testing.T) {
	s, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Create("gov", "firm", "sub-ana", "register_vehicle", "Golf", "1.0.0", map[string]any{
		"vin": map[string]any{"value": "WVWZZZ1KZAW000001", "status": "checked"}, "model": strings.Repeat("x", 201),
	}); err != nil {
		t.Fatal(err)
	}
	list, err := s.List("gov", "firm", func(string) []string { return []string{"vin", "model"} })
	if err != nil || len(list) != 1 {
		t.Fatalf("list: %+v %v", list, err)
	}
	if got := list[0].Summary; len(got) != 1 || got["vin"] != "WVWZZZ1KZAW000001" {
		t.Errorf("the summary is %v", got)
	}
}
