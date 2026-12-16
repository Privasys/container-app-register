// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE.

// Package insights keeps usage reports from an app's pages: labelled counts
// of which screens and controls are used, how actions end and how long they
// take, so the people who run a service can see where it gets in people's
// way. A report names no person, record or answer.
//
// A batch is folded into the day's counts as it arrives and is not kept.
// Nothing that names who sent it is kept: not the subject, the session, the
// organisation, the address or the user agent. The day's counts live beside
// the store, on the same sealed volume, as drafts do: never in the ledger,
// the transaction log, an export or a proof. They are statistics, never
// evidence.
//
// The register checks a batch's shape, not its words: which regions, actions
// and outcomes a page names is the app's vocabulary. Every word is bounded
// and lower case, a screen is a route pattern, and a field the shape doesn't
// name is refused, so content can't slip in.
package insights

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"
)

// MaxBatch bounds a batch, in bytes.
const MaxBatch = 16 << 10

// Threshold is the fewest contributions a figure served may rest on; fewer
// are held back.
const Threshold = 5

// KeepDays is how long a day's counts are kept, unless Open is told otherwise.
const KeepDays = 730

// ErrNotKept says this register keeps no usage reports (a standby).
var ErrNotKept = errors.New("this register keeps no usage reports")

// Signal is one count in a report.
type Signal struct {
	Kind    string `json:"kind"`
	From    string `json:"from"`
	To      string `json:"to"`
	Action  string `json:"action"`
	Outcome string `json:"outcome"`
	// Via is, for a return or a back, the screen the person came from.
	Via    string `json:"via,omitempty"`
	Bucket int    `json:"bucket"`
	Count  int    `json:"count"`
}

// Report is the counts of one view of one screen.
type Report struct {
	Screen         string   `json:"screen"`
	Revision       int      `json:"revision"`
	View           string   `json:"view"`
	Role           string   `json:"role"`
	Band           string   `json:"band"`
	Sequence       int      `json:"sequence"`
	VisibleSeconds int      `json:"visibleSeconds"`
	ActiveSeconds  int      `json:"activeSeconds"`
	Signals        []Signal `json:"signals"`
}

// Batch is what a page sends.
type Batch struct {
	Vocabulary int      `json:"vocabulary"`
	Build      string   `json:"build"`
	Journey    string   `json:"journey"`
	Sequence   int      `json:"sequence"`
	Dropped    int      `json:"dropped"`
	Reports    []Report `json:"reports"`
}

var (
	word    = regexp.MustCompile(`^[a-z][a-z0-9-]{0,39}$`)
	role    = regexp.MustCompile(`^[a-z][a-z0-9_]{0,39}$`)
	screen  = regexp.MustCompile(`^/[a-z0-9/:-]{0,80}$`)
	journey = regexp.MustCompile(`^[a-f0-9]{32}$`)
	build   = regexp.MustCompile(`^[\w.+-]{1,64}$`)
)

const maxCount = 65535

// Decode reads and checks a batch: strict, bounded, every word a word.
func Decode(r io.Reader) (*Batch, error) {
	raw, err := io.ReadAll(io.LimitReader(r, MaxBatch+1))
	if err != nil {
		return nil, fmt.Errorf("a usage report: %w", err)
	}
	if len(raw) > MaxBatch {
		return nil, fmt.Errorf("a usage report is at most %d KiB", MaxBatch>>10)
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	var b Batch
	if err := dec.Decode(&b); err != nil {
		return nil, fmt.Errorf("a usage report: %w", err)
	}
	if dec.More() {
		return nil, errors.New("a usage report is one JSON object")
	}
	return &b, b.check()
}

func (b *Batch) check() error {
	bad := func(what string) error { return fmt.Errorf("a usage report's %s is not allowed", what) }
	inRange := func(n, lo, hi int) bool { return n >= lo && n <= hi }
	switch {
	case !inRange(b.Vocabulary, 1, maxCount):
		return bad("vocabulary")
	case !build.MatchString(b.Build):
		return bad("build")
	case !journey.MatchString(b.Journey):
		return bad("journey")
	case !inRange(b.Sequence, 1, maxCount), !inRange(b.Dropped, 0, maxCount):
		return bad("sequence")
	case !inRange(len(b.Reports), 1, 4):
		return bad("number of reports")
	}
	for _, r := range b.Reports {
		switch {
		case !screen.MatchString(r.Screen):
			return bad("screen")
		case !inRange(r.Revision, 1, maxCount), !inRange(r.Sequence, 1, maxCount):
			return bad("revision")
		case !word.MatchString(r.View), !word.MatchString(r.Band), !role.MatchString(r.Role):
			return bad("context")
		case !inRange(r.VisibleSeconds, 0, maxCount), !inRange(r.ActiveSeconds, 0, maxCount):
			return bad("seconds")
		case len(r.Signals) > 20:
			return bad("number of signals")
		}
		for _, s := range r.Signals {
			for _, w := range []string{s.Kind, s.From, s.To, s.Action, s.Outcome} {
				if !word.MatchString(w) {
					return bad("signal")
				}
			}
			if s.Via != "" && !screen.MatchString(s.Via) {
				return bad("signal")
			}
			if !inRange(s.Bucket, 0, 5) || !inRange(s.Count, 1, maxCount) {
				return bad("signal")
			}
		}
	}
	return nil
}

// Row is a count over a period: a signal on a screen, in one vocabulary and
// revision, never merged with another's.
type Row struct {
	Vocabulary int    `json:"vocabulary"`
	Screen     string `json:"screen"`
	Revision   int    `json:"revision"`
	Kind       string `json:"kind"`
	From       string `json:"from"`
	To         string `json:"to"`
	Action     string `json:"action"`
	Outcome    string `json:"outcome"`
	Via        string `json:"via,omitempty"`
	Bucket     int    `json:"bucket"`
	Count      int    `json:"count"`
}

// Seconds is the time a screen was in view, and active, over a period.
type Seconds struct {
	Vocabulary int    `json:"vocabulary"`
	Screen     string `json:"screen"`
	Revision   int    `json:"revision"`
	Visible    int    `json:"visible"`
	Active     int    `json:"active"`
}

// Quality says how much was received, for reading the figures with care.
type Quality struct {
	Batches    int `json:"batches"`
	Duplicates int `json:"duplicates"`
	Dropped    int `json:"dropped"`
	Reports    int `json:"reports"`
	// Held is how many rows were held back for resting on fewer than
	// Threshold contributions.
	Held int `json:"held"`
}

// Answer is the report served for a period.
type Answer struct {
	From      string    `json:"from"`
	Through   string    `json:"through"`
	Threshold int       `json:"threshold"`
	Quality   Quality   `json:"quality"`
	Rows      []Row     `json:"rows"`
	Seconds   []Seconds `json:"seconds"`
}

// Filter narrows a period's counts to one view, role, width band or build.
type Filter struct {
	View, Role, Band, Build string
}

// day is one day's counts for one tenant, as kept on disk. The key of a
// count holds its context: build, vocabulary, screen, revision, view, role,
// band, then the signal.
type day struct {
	Batches    int            `json:"batches"`
	Duplicates int            `json:"duplicates"`
	Dropped    int            `json:"dropped"`
	Reports    map[string]int `json:"reports"`
	Counts     map[string]int `json:"counts"`
	Visible    map[string]int `json:"visible"`
	Active     map[string]int `json:"active"`
}

const sep = "\x1f"

// Store keeps the day's counts in a directory per tenant, named by a hash.
type Store struct {
	dir  string
	keep int
	now  func() time.Time
	mu   sync.Mutex
	// seen holds the (journey, sequence) pairs of today, in memory only, so
	// a batch delivered twice counts once. A restart forgets them.
	seen     map[string]struct{}
	seenDay  string
	prunedOn string
}

// Open prepares a store in dir, keeping each day's counts keepDays days (KeepDays when 0).
func Open(dir string, keepDays int) (*Store, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("insights: %w", err)
	}
	if keepDays <= 0 {
		keepDays = KeepDays
	}
	return &Store{dir: dir, keep: keepDays, now: time.Now, seen: map[string]struct{}{}}, nil
}

// SetClock replaces the clock, for tests.
func (s *Store) SetClock(now func() time.Time) { s.now = now }

func (s *Store) tenantDir(tenant string) string {
	sum := sha256.Sum256([]byte("insights\x00" + tenant))
	return filepath.Join(s.dir, hex.EncodeToString(sum[:16]))
}

func (s *Store) read(path string) (*day, error) {
	d := &day{Reports: map[string]int{}, Counts: map[string]int{}, Visible: map[string]int{}, Active: map[string]int{}}
	raw, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return d, nil
	}
	if err != nil {
		return nil, fmt.Errorf("insights: %w", err)
	}
	if err := json.Unmarshal(raw, d); err != nil {
		return nil, fmt.Errorf("insights: %w", err)
	}
	return d, nil
}

func (s *Store) write(path string, d *day) error {
	raw, err := json.Marshal(d)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return fmt.Errorf("insights: %w", err)
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, raw, 0o600); err != nil {
		return fmt.Errorf("insights: %w", err)
	}
	return os.Rename(tmp, path)
}

func add(m map[string]int, key string, n int) {
	if v := m[key] + n; v < 1<<31 {
		m[key] = v
	}
}

// Fold adds a checked batch to today's counts. The batch itself is not kept.
func (s *Store) Fold(tenant string, b *Batch) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	today := s.now().UTC().Format(time.DateOnly)
	if today != s.seenDay {
		s.seen, s.seenDay = map[string]struct{}{}, today
	}
	path := filepath.Join(s.tenantDir(tenant), today+".json")
	d, err := s.read(path)
	if err != nil {
		return err
	}
	delivery := tenant + sep + b.Journey + sep + fmt.Sprint(b.Sequence)
	if _, again := s.seen[delivery]; again {
		d.Duplicates++
		return s.write(path, d)
	}
	s.seen[delivery] = struct{}{}
	d.Batches++
	d.Dropped += b.Dropped
	for _, r := range b.Reports {
		context := strings.Join([]string{b.Build, fmt.Sprint(b.Vocabulary), r.Screen, fmt.Sprint(r.Revision), r.View, r.Role, r.Band}, sep)
		add(d.Reports, context, 1)
		add(d.Visible, context, r.VisibleSeconds)
		add(d.Active, context, r.ActiveSeconds)
		for _, sig := range r.Signals {
			add(d.Counts, strings.Join([]string{context, sig.Kind, sig.From, sig.To, sig.Action, sig.Outcome, sig.Via, fmt.Sprint(sig.Bucket)}, sep), sig.Count)
		}
	}
	if err := s.write(path, d); err != nil {
		return err
	}
	if s.prunedOn != today {
		s.prunedOn = today
		s.prune(tenant)
	}
	return nil
}

// prune removes the days older than the store keeps.
func (s *Store) prune(tenant string) {
	oldest := s.now().UTC().AddDate(0, 0, -s.keep).Format(time.DateOnly)
	entries, _ := os.ReadDir(s.tenantDir(tenant))
	for _, e := range entries {
		if name := strings.TrimSuffix(e.Name(), ".json"); name != e.Name() && name < oldest {
			_ = os.Remove(filepath.Join(s.tenantDir(tenant), e.Name()))
		}
	}
}

// Read sums the days from from to through (inclusive, "2006-01-02") for a
// tenant, narrowed by filter, with every row and every time under
// Threshold held back.
func (s *Store) Read(tenant string, from, through time.Time, f Filter) (*Answer, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	rows := map[string]int{}
	visible, active, views := map[string]int{}, map[string]int{}, map[string]int{}
	var q Quality
	for at := from.UTC(); !at.After(through.UTC()); at = at.AddDate(0, 0, 1) {
		d, err := s.read(filepath.Join(s.tenantDir(tenant), at.Format(time.DateOnly)+".json"))
		if err != nil {
			return nil, err
		}
		q.Batches += d.Batches
		q.Duplicates += d.Duplicates
		q.Dropped += d.Dropped
		keep := func(context string) (string, bool) {
			p := strings.Split(context, sep)
			if len(p) < 7 || (f.Build != "" && p[0] != f.Build) || (f.View != "" && p[4] != f.View) ||
				(f.Role != "" && p[5] != f.Role) || (f.Band != "" && p[6] != f.Band) {
				return "", false
			}
			// The screen's own key: vocabulary, screen, revision. Builds, views,
			// roles and bands are summed; vocabularies and revisions never.
			return strings.Join(p[1:4], sep), true
		}
		for context, n := range d.Reports {
			if _, ok := keep(context); ok {
				q.Reports += n
			}
		}
		for context, n := range d.Visible {
			if key, ok := keep(context); ok {
				visible[key] += n
				active[key] += d.Active[context]
			}
		}
		for key, n := range d.Counts {
			p := strings.Split(key, sep)
			if len(p) != 14 {
				continue
			}
			screenKey, ok := keep(strings.Join(p[:7], sep))
			if !ok {
				continue
			}
			rows[screenKey+sep+strings.Join(p[7:], sep)] += n
			if p[7] == "view" {
				views[screenKey] += n
			}
		}
	}
	a := &Answer{From: from.UTC().Format(time.DateOnly), Through: through.UTC().Format(time.DateOnly), Threshold: Threshold, Rows: []Row{}, Seconds: []Seconds{}}
	for key, n := range rows {
		if n < Threshold {
			q.Held++
			continue
		}
		p := strings.Split(key, sep)
		var vocabulary, revision, bucket int
		fmt.Sscan(p[0], &vocabulary)
		fmt.Sscan(p[2], &revision)
		fmt.Sscan(p[9], &bucket)
		a.Rows = append(a.Rows, Row{Vocabulary: vocabulary, Screen: p[1], Revision: revision, Kind: p[3], From: p[4], To: p[5], Action: p[6], Outcome: p[7], Via: p[8], Bucket: bucket, Count: n})
	}
	for key, seconds := range visible {
		// Times are served only for screens opened often enough to serve.
		if views[key] < Threshold {
			continue
		}
		p := strings.Split(key, sep)
		var vocabulary, revision int
		fmt.Sscan(p[0], &vocabulary)
		fmt.Sscan(p[2], &revision)
		a.Seconds = append(a.Seconds, Seconds{Vocabulary: vocabulary, Screen: p[1], Revision: revision, Visible: seconds, Active: active[key]})
	}
	sort.Slice(a.Rows, func(i, j int) bool {
		x, y := a.Rows[i], a.Rows[j]
		if x.Screen != y.Screen {
			return x.Screen < y.Screen
		}
		if x.Count != y.Count {
			return x.Count > y.Count
		}
		return fmt.Sprint(x) < fmt.Sprint(y)
	})
	sort.Slice(a.Seconds, func(i, j int) bool { return a.Seconds[i].Screen < a.Seconds[j].Screen })
	a.Quality = q
	return a, nil
}
