// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE.

package drafts

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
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
	if list, _ := s.List("gov", "dealer-0002"); len(list) != 0 {
		t.Errorf("another firm lists %d drafts", len(list))
	}
	list, err := s.List("gov", "dealer-0001")
	if err != nil || len(list) != 1 || list[0].Payload != nil {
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

// A document a colleague attached survives a save of another section, and
// replacing a document someone changed since is refused like a section.
func TestEvidenceIsSavedBySectionToo(t *testing.T) {
	s, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	d, err := s.Create("gov", "dealer-0001", "sub-ana", "register_vehicle", "Blue Golf", "1.0.0",
		map[string]any{"vehicle": "Golf", "keeper": "A"})
	if err != nil {
		t.Fatal(err)
	}
	digestX, digestY := strings.Repeat("a", 64), strings.Repeat("b", 64)
	if _, err := s.SaveSections("gov", "dealer-0001", "sub-ana", d.ID, map[string]int{}, nil, nil,
		map[string]int{"proof": 0}, map[string]string{"proof": digestX}); err != nil {
		t.Fatal(err)
	}
	// Rhys read the draft before the document was attached, and saves keeper.
	got, err := s.SaveSections("gov", "dealer-0001", "sub-rhys", d.ID, map[string]int{"keeper": 1}, nil,
		map[string]any{"keeper": "B"}, nil, nil)
	if err != nil || got.Evidence["proof"] != digestX || got.EvidenceSections["proof"].Version != 1 {
		t.Fatalf("a colleague's section save lost the document: %+v %v", got, err)
	}
	_, err = s.SaveSections("gov", "dealer-0001", "sub-rhys", d.ID, map[string]int{}, nil, nil,
		map[string]int{"proof": 0}, map[string]string{"proof": digestY})
	var conflict *ConflictError
	if !errors.As(err, &conflict) || len(conflict.Sections) != 1 || !conflict.Sections[0].Evidence ||
		conflict.Sections[0].Section != "proof" || conflict.Sections[0].UpdatedBy != "sub-ana" {
		t.Fatalf("replacing a document changed since: %v", err)
	}
	if _, err := s.SaveSections("gov", "dealer-0001", "sub-rhys", d.ID, map[string]int{}, nil, nil,
		nil, map[string]string{"proof": digestY}); err == nil {
		t.Error("evidence not named among the evidence sections was saved")
	}
	// A whole save moves the evidence it changes, so a section save that
	// read the document before is refused.
	got, err = s.Save("gov", "dealer-0001", "sub-ana", d.ID, got.Revision, "Blue Golf", got.Payload, map[string]string{})
	if err != nil || len(got.Evidence) != 0 || got.EvidenceSections["proof"].Version != 2 {
		t.Fatalf("a whole save removing the document: %+v %v", got, err)
	}
}

// Saves of different sections at once all stand: the store reads, checks
// and writes each under one lock.
func TestSectionSavesAtOnceAllStand(t *testing.T) {
	s, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	d, err := s.Create("gov", "dealer-0001", "sub-ana", "register_vehicle", "Many hands", "1.0.0", map[string]any{})
	if err != nil {
		t.Fatal(err)
	}
	const n = 24
	var wg sync.WaitGroup
	errs := make(chan error, n)
	for i := range n {
		wg.Add(1)
		go func() {
			defer wg.Done()
			name := fmt.Sprintf("part_%d", i)
			_, err := s.SaveSections("gov", "dealer-0001", "sub-ana", d.ID, map[string]int{name: 0}, nil,
				map[string]any{name: i}, nil, nil)
			errs <- err
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Error(err)
		}
	}
	got, err := s.Get("gov", "dealer-0001", d.ID)
	if err != nil || len(got.Payload) != n || got.Revision != n+1 {
		t.Errorf("%d of %d sections stand, at revision %d (%v)", len(got.Payload), n, got.Revision, err)
	}
}

func TestColleaguesSavingDifferentSectionsBothSucceed(t *testing.T) {
	s, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	d, err := s.Create("gov", "dealer-0001", "sub-ana", "register_vehicle", "Blue Golf", "1.0.0",
		map[string]any{"vehicle": map[string]any{"model": "Golf"}, "keeper": map[string]any{"name": "A"}})
	if err != nil || d.Sections["vehicle"].Version != 1 || d.Sections["keeper"].Version != 1 {
		t.Fatalf("create: %+v %v", d, err)
	}

	// Both read the draft at its first version; each saves their own section.
	if _, err := s.SaveSections("gov", "dealer-0001", "sub-ana", d.ID, map[string]int{"vehicle": 1}, nil,
		map[string]any{"vehicle": map[string]any{"model": "Golf GTI"}}, nil, nil); err != nil {
		t.Fatalf("ana: %v", err)
	}
	saved, err := s.SaveSections("gov", "dealer-0001", "sub-rhys", d.ID, map[string]int{"keeper": 1}, nil,
		map[string]any{"keeper": map[string]any{"name": "B"}}, nil, nil)
	if err != nil {
		t.Fatalf("rhys: %v", err)
	}
	if saved.Payload["vehicle"].(map[string]any)["model"] != "Golf GTI" || saved.Payload["keeper"].(map[string]any)["name"] != "B" {
		t.Errorf("the saves did not merge: %v", saved.Payload)
	}
	if saved.Revision != 3 || saved.Title != "Blue Golf" || saved.Sections["vehicle"].UpdatedBy != "sub-ana" || saved.Sections["keeper"].UpdatedBy != "sub-rhys" {
		t.Errorf("the draft stands as %+v", saved)
	}

	// Saving the same section over a newer version is refused, naming who
	// saved it, and nothing is written.
	s.SetClock(func() time.Time { return time.Unix(1765000000, 0) })
	if _, err := s.SaveSections("gov", "dealer-0001", "sub-rhys", d.ID, map[string]int{"vehicle": 2}, nil,
		map[string]any{"vehicle": map[string]any{"model": "Polo"}}, nil, nil); err != nil {
		t.Fatal(err)
	}
	_, err = s.SaveSections("gov", "dealer-0001", "sub-ana", d.ID, map[string]int{"vehicle": 2}, nil,
		map[string]any{"vehicle": map[string]any{"model": "Golf R"}}, nil, nil)
	var conflict *ConflictError
	if !errors.As(err, &conflict) || !errors.Is(err, ErrConflict) || len(conflict.Sections) != 1 {
		t.Fatalf("a stale section save: %v", err)
	}
	if c := conflict.Sections[0]; c.Section != "vehicle" || c.UpdatedBy != "sub-rhys" || c.UpdatedAt != 1765000000 || c.Version != 3 {
		t.Errorf("the conflict names %+v", c)
	}
	got, _ := s.Get("gov", "dealer-0001", d.ID)
	if got.Payload["vehicle"].(map[string]any)["model"] != "Polo" {
		t.Errorf("a refused save was written: %v", got.Payload)
	}

	// A stale section saved with the value it already has is no conflict;
	// a section named and left out of the payload is removed.
	if _, err := s.SaveSections("gov", "dealer-0001", "sub-ana", d.ID, map[string]int{"vehicle": 1}, nil,
		map[string]any{"vehicle": map[string]any{"model": "Polo"}}, nil, nil); err != nil {
		t.Errorf("an unchanged section: %v", err)
	}
	got, err = s.SaveSections("gov", "dealer-0001", "sub-ana", d.ID, map[string]int{"keeper": 2}, nil, nil, nil, nil)
	if _, kept := got.Payload["keeper"]; err != nil || kept || got.Sections["keeper"].Version != 3 {
		t.Errorf("a removed section: %v %+v", err, got)
	}
	if _, err := s.SaveSections("gov", "dealer-0001", "sub-ana", d.ID, map[string]int{}, nil,
		map[string]any{"other": 1}, nil, nil); err == nil {
		t.Error("a payload section not named was saved")
	}

	// A whole save by revision still works as before, and moves only the
	// sections it changed.
	whole, err := s.Save("gov", "dealer-0001", "sub-ana", d.ID, got.Revision, "Polo", map[string]any{"vehicle": map[string]any{"model": "Polo"}, "notes": "x"}, nil)
	if err != nil || whole.Sections["vehicle"].Version != 3 || whole.Sections["notes"].Version != 1 {
		t.Errorf("a whole save: %v %+v", err, whole)
	}
}
