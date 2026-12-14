// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE.

// Package drafts keeps the proposals people are still writing.
//
// A draft is not a record of the register: it is saved on every answer, and
// writing each save into the ledger would fill it with versions nobody will
// ever need. Drafts live beside the store, on the same sealed volume, so they
// are encrypted at rest and never leave the enclave; they are never kept in
// the browser. A draft becomes part of the ledger only when it is submitted,
// as a proposal, and is deleted then.
//
// A draft belongs to an owner: the person's organisation when they belong
// to one, so a colleague can carry on with it, and otherwise the person.
//
// Colleagues may write one draft at once. Each top-level property of the
// payload is a section with its own version, so a save that names the
// sections it changes, and the versions it read them at, merges with a
// colleague's save of other sections, and is refused only over a section
// someone else saved meanwhile. Nothing is locked.
package drafts

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"
)

// MaxPayload bounds a draft, as a request body is bounded.
const MaxPayload = 1 << 20

// ErrConflict says the draft changed since the revision the writer read.
var ErrConflict = errors.New("the draft was changed elsewhere since you opened it")

// SectionConflict names a section saved by someone else since the writer
// read it: who saved it, when, and the version it is at now.
type SectionConflict struct {
	Section string `json:"section"`
	// Evidence says the section is an evidence key, not a payload property.
	Evidence  bool   `json:"evidence,omitempty"`
	Version   int    `json:"version"`
	UpdatedBy string `json:"updated_by"`
	UpdatedAt int64  `json:"updated_at"`
}

// ConflictError lists the sections a save was refused over. It is an
// ErrConflict.
type ConflictError struct {
	Sections []SectionConflict
}

func (e *ConflictError) Error() string {
	names := make([]string, len(e.Sections))
	for i, c := range e.Sections {
		names[i] = c.Section
	}
	return fmt.Sprintf("%s: %s", ErrConflict, strings.Join(names, ", "))
}

// Is makes a ConflictError an ErrConflict.
func (e *ConflictError) Is(target error) bool { return target == ErrConflict }

// ErrNotFound says there is no such draft for this owner.
var ErrNotFound = errors.New("no such draft")

// Draft is one proposal in writing.
type Draft struct {
	ID       string         `json:"id"`
	Owner    string         `json:"owner"`
	Workflow string         `json:"workflow"`
	Title    string         `json:"title"`
	Payload  map[string]any `json:"payload,omitempty"`
	// Evidence maps a declared evidence key to the SHA-256 of the document
	// presented, as a proposal carries it.
	Evidence map[string]string `json:"evidence,omitempty"`
	// Scheme is the version of the pack the draft was written against, so
	// a draft from an earlier version can be carried over or flagged.
	Scheme    string `json:"scheme"`
	CreatedBy string `json:"created_by"`
	CreatedAt int64  `json:"created_at"`
	UpdatedBy string `json:"updated_by"`
	UpdatedAt int64  `json:"updated_at"`
	Revision  int    `json:"revision"`
	// ResubmissionOf is the returned proposal this draft answers.
	ResubmissionOf string `json:"resubmission_of,omitempty"`
	// Summary is set only in a list: the payload properties the workflow
	// names for it, and nothing else of the payload.
	Summary map[string]any `json:"summary,omitempty"`
	// Sections keeps, for each top-level property of the payload, the
	// version it is at and who saved it last. A draft written before
	// sections were kept has none: each of its sections is at version 0.
	Sections map[string]Section `json:"sections,omitempty"`
	// EvidenceSections does the same for each evidence key, so a document
	// a colleague attached is not lost to a save of another section.
	EvidenceSections map[string]Section `json:"evidence_sections,omitempty"`
}

// Section is where one top-level property of a draft's payload stands. A
// property removed from the payload keeps its section, so a writer who
// read it before it was removed is refused as over any other change.
type Section struct {
	Version   int    `json:"version"`
	UpdatedBy string `json:"updated_by"`
	UpdatedAt int64  `json:"updated_at"`
}

// sectionVersion is the version a section is at; one never saved is at 0.
func (d *Draft) sectionVersion(name string) int {
	return d.Sections[name].Version
}

// put writes one section's value, or removes it when present is false,
// and moves the section to a new version if that changed anything.
func (d *Draft) put(name string, value any, present bool, author string, at int64) {
	old, had := d.Payload[name]
	if had == present && reflect.DeepEqual(old, value) {
		return
	}
	if d.Payload == nil {
		d.Payload = map[string]any{}
	}
	if present {
		d.Payload[name] = value
	} else {
		delete(d.Payload, name)
	}
	if d.Sections == nil {
		d.Sections = map[string]Section{}
	}
	d.Sections[name] = Section{Version: d.sectionVersion(name) + 1, UpdatedBy: author, UpdatedAt: at}
}

// putEvidence does for one evidence key what put does for a section: it
// sets or removes the document, moving the key to a new version if that
// changed anything.
func (d *Draft) putEvidence(key, digest string, present bool, author string, at int64) {
	old, had := d.Evidence[key]
	if had == present && old == digest {
		return
	}
	if d.Evidence == nil {
		d.Evidence = map[string]string{}
	}
	if present {
		d.Evidence[key] = digest
	} else {
		delete(d.Evidence, key)
	}
	if d.EvidenceSections == nil {
		d.EvidenceSections = map[string]Section{}
	}
	d.EvidenceSections[key] = Section{Version: d.EvidenceSections[key].Version + 1, UpdatedBy: author, UpdatedAt: at}
}

// summaryLimit is the longest text a summary carries: a value longer than
// a name or a reference is left out rather than cut.
const summaryLimit = 200

// Store keeps drafts in a directory, one file per draft, under a directory
// per owner named by a hash, so no name or subject appears on disk.
type Store struct {
	dir string
	mu  sync.Mutex
	now func() time.Time
}

// Open prepares a store in dir.
func Open(dir string) (*Store, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("drafts: %w", err)
	}
	return &Store{dir: dir, now: time.Now}, nil
}

// SetClock replaces the clock, for tests.
func (s *Store) SetClock(now func() time.Time) { s.now = now }

func (s *Store) ownerDir(tenant, owner string) string {
	sum := sha256.Sum256([]byte(tenant + "\x00" + owner))
	return filepath.Join(s.dir, hex.EncodeToString(sum[:16]))
}

func validID(id string) bool {
	if len(id) != 32 {
		return false
	}
	_, err := hex.DecodeString(id)
	return err == nil
}

func (s *Store) path(tenant, owner, id string) (string, error) {
	if !validID(id) {
		return "", ErrNotFound
	}
	return filepath.Join(s.ownerDir(tenant, owner), id+".json"), nil
}

func (s *Store) read(path string) (*Draft, error) {
	raw, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("drafts: %w", err)
	}
	var d Draft
	if err := json.Unmarshal(raw, &d); err != nil {
		return nil, fmt.Errorf("drafts: %w", err)
	}
	return &d, nil
}

func (s *Store) write(path string, d *Draft) error {
	raw, err := json.Marshal(d)
	if err != nil {
		return err
	}
	if len(raw) > MaxPayload {
		return fmt.Errorf("a draft is at most %d KiB", MaxPayload/1024)
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return fmt.Errorf("drafts: %w", err)
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, raw, 0o600); err != nil {
		return fmt.Errorf("drafts: %w", err)
	}
	return os.Rename(tmp, path)
}

// Create starts a draft.
func (s *Store) Create(tenant, owner, author, workflow, title, scheme string, payload map[string]any) (*Draft, error) {
	return s.CreateFrom(tenant, owner, author, workflow, title, scheme, payload, nil, "")
}

// CreateFrom keeps one replacement draft per returned proposal and owner.
func (s *Store) CreateFrom(tenant, owner, author, workflow, title, scheme string, payload map[string]any, evidence map[string]string, returned string) (*Draft, error) {
	raw := make([]byte, 16)
	if returned == "" {
		if _, err := rand.Read(raw); err != nil {
			return nil, err
		}
	} else {
		sum := sha256.Sum256([]byte(tenant + "\x00" + owner + "\x00" + returned))
		copy(raw, sum[:16])
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	at := s.now().Unix()
	d := &Draft{
		ID: hex.EncodeToString(raw), Owner: owner, Workflow: workflow, Title: title, Payload: payload, Evidence: evidence, Scheme: scheme,
		CreatedBy: author, CreatedAt: at, UpdatedBy: author, UpdatedAt: at, Revision: 1, ResubmissionOf: returned,
	}
	if len(payload) > 0 {
		d.Sections = make(map[string]Section, len(payload))
		for name := range payload {
			d.Sections[name] = Section{Version: 1, UpdatedBy: author, UpdatedAt: at}
		}
	}
	if len(evidence) > 0 {
		d.EvidenceSections = make(map[string]Section, len(evidence))
		for key := range evidence {
			d.EvidenceSections[key] = Section{Version: 1, UpdatedBy: author, UpdatedAt: at}
		}
	}
	path, _ := s.path(tenant, owner, d.ID)
	if returned != "" {
		prior, err := s.read(path)
		if !errors.Is(err, ErrNotFound) {
			return prior, err
		}
	}
	return d, s.write(path, d)
}

// Get reads one draft.
func (s *Store) Get(tenant, owner, id string) (*Draft, error) {
	path, err := s.path(tenant, owner, id)
	if err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.read(path)
}

// Save replaces a draft's title and payload, if it is still at the revision
// the writer read; the answer is the draft at its new revision. Each
// section whose value changed moves to a new version.
func (s *Store) Save(tenant, owner, author, id string, revision int, title string, payload map[string]any, evidence map[string]string) (*Draft, error) {
	path, err := s.path(tenant, owner, id)
	if err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	d, err := s.read(path)
	if err != nil {
		return nil, err
	}
	if d.Revision != revision {
		return d, ErrConflict
	}
	at := s.now().Unix()
	for name := range d.Payload {
		if _, kept := payload[name]; !kept {
			d.put(name, nil, false, author, at)
		}
	}
	for name, value := range payload {
		d.put(name, value, true, author, at)
	}
	d.Title = title
	if evidence != nil {
		for key := range d.Evidence {
			if _, kept := evidence[key]; !kept {
				d.putEvidence(key, "", false, author, at)
			}
		}
		for key, digest := range evidence {
			d.putEvidence(key, digest, true, author, at)
		}
	}
	d.UpdatedBy, d.UpdatedAt, d.Revision = author, at, d.Revision+1
	return d, s.write(path, d)
}

// SaveSections writes only the sections named in bases, each with the
// version the writer read it at, and leaves the others as they are, so
// colleagues saving different sections both succeed. A named section
// absent from payload is removed. A section saved by someone else since
// it was read is refused with a ConflictError, and nothing is written;
// a section whose value the save leaves as it is now is not a conflict.
// Evidence keys are sections too: only those named in evidenceBases are
// written, each at the version it was read at, a named key absent from
// evidence removing its document. The title is replaced only when one is
// given; it is a label, and the last save of it stands.
func (s *Store) SaveSections(tenant, owner, author, id string, bases map[string]int, title *string, payload map[string]any, evidenceBases map[string]int, evidence map[string]string) (*Draft, error) {
	for name := range payload {
		if _, ok := bases[name]; !ok {
			return nil, fmt.Errorf("the payload holds %q, which is not among the sections saved", name)
		}
	}
	for key := range evidence {
		if _, ok := evidenceBases[key]; !ok {
			return nil, fmt.Errorf("the evidence holds %q, which is not among the evidence sections saved", key)
		}
	}
	path, err := s.path(tenant, owner, id)
	if err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	d, err := s.read(path)
	if err != nil {
		return nil, err
	}
	names := make([]string, 0, len(bases))
	for name := range bases {
		names = append(names, name)
	}
	sort.Strings(names)
	var conflicts []SectionConflict
	for _, name := range names {
		if d.sectionVersion(name) == bases[name] {
			continue
		}
		old, had := d.Payload[name]
		value, present := payload[name]
		if had == present && reflect.DeepEqual(old, value) {
			continue
		}
		sec := d.Sections[name]
		conflicts = append(conflicts, SectionConflict{Section: name, Version: sec.Version, UpdatedBy: sec.UpdatedBy, UpdatedAt: sec.UpdatedAt})
	}
	keys := make([]string, 0, len(evidenceBases))
	for key := range evidenceBases {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	for _, key := range keys {
		sec := d.EvidenceSections[key]
		if sec.Version == evidenceBases[key] {
			continue
		}
		old, had := d.Evidence[key]
		digest, present := evidence[key]
		if had == present && old == digest {
			continue
		}
		conflicts = append(conflicts, SectionConflict{Section: key, Evidence: true, Version: sec.Version, UpdatedBy: sec.UpdatedBy, UpdatedAt: sec.UpdatedAt})
	}
	if len(conflicts) > 0 {
		return d, &ConflictError{Sections: conflicts}
	}
	at := s.now().Unix()
	for _, name := range names {
		value, present := payload[name]
		d.put(name, value, present, author, at)
	}
	for _, key := range keys {
		digest, present := evidence[key]
		d.putEvidence(key, digest, present, author, at)
	}
	if title != nil {
		d.Title = *title
	}
	d.UpdatedBy, d.UpdatedAt, d.Revision = author, at, d.Revision+1
	return d, s.write(path, d)
}

// Delete removes a draft.
func (s *Store) Delete(tenant, owner, id string) error {
	path, err := s.path(tenant, owner, id)
	if err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := os.Remove(path); errors.Is(err, os.ErrNotExist) {
		return ErrNotFound
	} else if err != nil {
		return fmt.Errorf("drafts: %w", err)
	}
	return nil
}

// List returns an owner's drafts without their payloads, newest first. Each
// carries a summary of the payload properties fields names for its workflow,
// when they are present; fields may be nil, for none.
func (s *Store) List(tenant, owner string, fields func(workflow string) []string) ([]*Draft, error) {
	return s.ListForWorkflows(tenant, owner, nil, fields)
}

// ListForWorkflows is List for the drafts of the given workflows only.
func (s *Store) ListForWorkflows(tenant, owner string, workflows []string, fields func(workflow string) []string) ([]*Draft, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	entries, err := os.ReadDir(s.ownerDir(tenant, owner))
	if errors.Is(err, os.ErrNotExist) {
		return []*Draft{}, nil
	}
	if err != nil {
		return nil, fmt.Errorf("drafts: %w", err)
	}
	out := []*Draft{}
	for _, e := range entries {
		if e.IsDir() || filepath.Ext(e.Name()) != ".json" {
			continue
		}
		d, err := s.read(filepath.Join(s.ownerDir(tenant, owner), e.Name()))
		if err != nil {
			continue
		}
		if len(workflows) > 0 && !slices.Contains(workflows, d.Workflow) {
			continue
		}
		d.Summary = map[string]any{}
		if fields != nil {
			for _, f := range fields(d.Workflow) {
				if v, ok := summaryValue(d.Payload[f]); ok {
					d.Summary[f] = v
				}
			}
		}
		d.Payload = nil
		out = append(out, d)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].UpdatedAt != out[j].UpdatedAt {
			return out[i].UpdatedAt > out[j].UpdatedAt
		}
		return out[i].ID < out[j].ID
	})
	return out, nil
}

// summaryValue is a single short value, read from an envelope's value
// member when the property is one.
func summaryValue(v any) (any, bool) {
	if m, ok := v.(map[string]any); ok {
		v = m["value"]
	}
	switch t := v.(type) {
	case string:
		return t, len(t) <= summaryLimit
	case float64, bool:
		return t, true
	}
	return nil, false
}
