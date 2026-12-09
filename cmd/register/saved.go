// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE.

package main

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/Privasys/container-app-register/internal/keys"
)

// The runtime re-arms its configure gate on every restart, but the sealed
// volume keeps the register's store. A register that kept its configuration
// beside the store brings itself back up after a restart, as the platform
// asks of an app with a volume, instead of answering 503 until someone sends
// the configure call again.
//
// What is kept is the configuration of the register itself: its tenant, its
// pack (inline, or the name of one baked into the image), the checkpoint
// interval. Mail, sources, sign-in and approvals keep their own settings
// beside it already. The commitment key is never kept: the file says only
// whether it was derived from the register's own secret, which restarts
// unattended, or delivered, which waits for the key to be delivered again.

const savedFile = "configuration.json"

// savedVersion is the shape of the file; a file of another version is
// refused, not guessed at.
const savedVersion = 1

type savedConfiguration struct {
	Version            int             `json:"version"`
	Tenant             string          `json:"tenant"`
	Pack               json.RawMessage `json:"pack,omitempty"`
	PackRef            string          `json:"pack_ref,omitempty"`
	CheckpointInterval string          `json:"checkpoint_interval,omitempty"`
	// CommitmentKey says where the key came from: keys.SourceDerived or
	// keys.SourceDelivered. A delivered key's fingerprint, the value the
	// attestation certificate already publishes, says which key the
	// configuration was made with.
	CommitmentKey            string `json:"commitment_key"`
	CommitmentKeyFingerprint string `json:"commitment_key_fingerprint,omitempty"`
}

// loadSaved reads the kept configuration: nil when there is none. A file
// that is there but cannot be read whole is an error, and the register does
// not start on part of it.
func loadSaved(dir string) (*savedConfiguration, error) {
	raw, err := os.ReadFile(filepath.Join(dir, savedFile))
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("saved configuration: %w", err)
	}
	var saved savedConfiguration
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&saved); err != nil {
		return nil, fmt.Errorf("saved configuration %s is unreadable, so the register will not start on part of it: %w", savedFile, err)
	}
	if dec.More() {
		return nil, fmt.Errorf("saved configuration %s has trailing data, so the register will not start on part of it", savedFile)
	}
	if err := saved.check(); err != nil {
		return nil, fmt.Errorf("saved configuration %s: %w", savedFile, err)
	}
	return &saved, nil
}

func (s *savedConfiguration) check() error {
	if s.Version != savedVersion {
		return fmt.Errorf("version %d is not %d", s.Version, savedVersion)
	}
	if s.Tenant == "" {
		return errors.New("it names no tenant")
	}
	if (len(s.Pack) == 0) == (s.PackRef == "") {
		return errors.New("it names neither a pack nor a pack_ref, or both")
	}
	if len(s.Pack) > 0 && !json.Valid(s.Pack) {
		return errors.New("its pack is not JSON")
	}
	switch s.CommitmentKey {
	case keys.SourceDerived:
		if s.CommitmentKeyFingerprint != "" {
			return errors.New("a derived commitment key carries no fingerprint")
		}
	case keys.SourceDelivered:
		if raw, err := hex.DecodeString(s.CommitmentKeyFingerprint); err != nil || len(raw) != 32 {
			return errors.New("a delivered commitment key needs its fingerprint")
		}
	default:
		return fmt.Errorf("commitment_key is %q, not %q or %q", s.CommitmentKey, keys.SourceDerived, keys.SourceDelivered)
	}
	return nil
}

// save writes the configuration whole or not at all: a temporary file,
// synced, then renamed over the old one.
func (s *savedConfiguration) save(dir string) error {
	s.Version = savedVersion
	if err := s.check(); err != nil {
		return fmt.Errorf("saved configuration: %w", err)
	}
	raw, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, savedFile+".*.tmp")
	if err != nil {
		return fmt.Errorf("saved configuration: %w", err)
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.Write(raw); err != nil {
		tmp.Close()
		return fmt.Errorf("saved configuration: %w", err)
	}
	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		return fmt.Errorf("saved configuration: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return fmt.Errorf("saved configuration: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("saved configuration: %w", err)
	}
	if err := os.Rename(tmp.Name(), filepath.Join(dir, savedFile)); err != nil {
		return fmt.Errorf("saved configuration: %w", err)
	}
	return nil
}

// document is the configure call the kept configuration stands for, without
// the commitment key.
func (s *savedConfiguration) document() configuration {
	return configuration{
		Tenant: s.Tenant, Pack: s.Pack, PackRef: s.PackRef, CheckpointInterval: s.CheckpointInterval,
	}
}

// fillFrom completes a configure call from the kept configuration: what the
// call does not name, the kept configuration gives. A pack and a pack_ref
// are one choice, so a call naming either replaces both.
func (doc *configuration) fillFrom(s *savedConfiguration) {
	if s == nil {
		return
	}
	if doc.Tenant == "" {
		doc.Tenant = s.Tenant
	}
	if len(doc.Pack) == 0 && doc.PackRef == "" {
		doc.Pack, doc.PackRef = s.Pack, s.PackRef
	}
	if doc.CheckpointInterval == "" {
		doc.CheckpointInterval = s.CheckpointInterval
	}
}
