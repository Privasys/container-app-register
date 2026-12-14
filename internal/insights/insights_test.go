// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE.

package insights

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func batch(journey string, sequence int, screen string) *Batch {
	return &Batch{
		Vocabulary: 4, Build: "1.0.0", Journey: journey, Sequence: sequence,
		Reports: []Report{{
			Screen: screen, Revision: 1, View: "continuous", Role: "clerk", Band: "laptop",
			Sequence: 1, VisibleSeconds: 12, ActiveSeconds: 8,
			Signals: []Signal{{Kind: "view", From: "page", To: "page", Action: "none", Outcome: "success", Bucket: 1, Count: 1}},
		}},
	}
}

func journeyID(n int) string { return strings.Repeat("0", 31) + string(rune('a'+n)) }

func TestCountsAreKeptAndSmallOnesHeldBack(t *testing.T) {
	dir := t.TempDir()
	s, err := Open(dir, 0)
	if err != nil {
		t.Fatal(err)
	}
	today := time.Date(2026, 12, 14, 10, 0, 0, 0, time.UTC)
	s.SetClock(func() time.Time { return today })
	for i := range 5 {
		if err := s.Fold("gov", batch(journeyID(i), 1, "/records")); err != nil {
			t.Fatal(err)
		}
	}
	// The same batch twice counts once.
	if err := s.Fold("gov", batch(journeyID(0), 1, "/records")); err != nil {
		t.Fatal(err)
	}
	// One visit to another screen is too few to show.
	if err := s.Fold("gov", batch(journeyID(9), 1, "/search")); err != nil {
		t.Fatal(err)
	}

	a, err := s.Read("gov", today, today, Filter{})
	if err != nil {
		t.Fatal(err)
	}
	if a.Quality.Batches != 6 || a.Quality.Duplicates != 1 || a.Quality.Held != 1 {
		t.Errorf("quality %+v", a.Quality)
	}
	if len(a.Rows) != 1 || a.Rows[0].Screen != "/records" || a.Rows[0].Count != 5 {
		t.Errorf("rows %+v", a.Rows)
	}
	if len(a.Seconds) != 1 || a.Seconds[0].Visible != 60 {
		t.Errorf("seconds %+v", a.Seconds)
	}
	if a, _ := s.Read("gov", today, today, Filter{View: "standard"}); len(a.Rows) != 0 {
		t.Errorf("another view's counts were served: %+v", a.Rows)
	}
	if a, _ := s.Read("other", today, today, Filter{}); len(a.Rows) != 0 {
		t.Errorf("another tenant's counts were served: %+v", a.Rows)
	}

	// Nothing on disk names the tenant or a journey.
	err = filepath.WalkDir(dir, func(path string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		raw, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		for _, secret := range []string{"gov", journeyID(0)} {
			if strings.Contains(path, secret) || strings.Contains(string(raw), secret) {
				t.Errorf("%s names %q", path, secret)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

func TestABatchIsStrict(t *testing.T) {
	good := `{"vocabulary":4,"build":"1.0.0","journey":"` + journeyID(0) + `","sequence":1,"dropped":0,"reports":[{"screen":"/records","revision":1,"view":"continuous","role":"clerk","band":"laptop","sequence":1,"visibleSeconds":3,"activeSeconds":1,"signals":[]}]}`
	if _, err := Decode(strings.NewReader(good)); err != nil {
		t.Fatalf("a good batch was refused: %v", err)
	}
	for name, bad := range map[string]string{
		"an extra field":   strings.Replace(good, `"dropped":0`, `"dropped":0,"name":"Ana"`, 1),
		"content as words": strings.Replace(good, `"/records"`, `"/records/Ana North"`, 1),
		"a capital":        strings.Replace(good, `"clerk"`, `"Clerk"`, 1),
		"no reports":       strings.Replace(good, `"reports":[`, `"reports":[],"x":[`, 1),
		"too large":        good + strings.Repeat(" ", MaxBatch),
	} {
		if _, err := Decode(strings.NewReader(bad)); err == nil {
			t.Errorf("%s was accepted", name)
		}
	}
}
