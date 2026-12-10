// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE.

package main

import (
	"bytes"
	"context"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/Privasys/container-app-register/internal/api"
	"github.com/Privasys/container-app-register/internal/config"
	"github.com/Privasys/container-app-register/internal/keys"
	"github.com/Privasys/container-app-register/internal/pack"
)

// restore brings the register back from the configuration it kept, when it
// kept one. With a derived commitment key it configures itself, brings back
// the settings kept beside it, and tells the runtime it is configured. With a
// delivered key it stays unconfigured and the runtime's gate stays armed,
// until a configure call delivers the key again: the key is never kept, so a
// restart cannot open the store without it.
func (a *application) restore() {
	if a.saved == nil || a.cfg.Mode == config.ModeStandby {
		return
	}
	if a.saved.CommitmentKey == keys.SourceDelivered {
		a.server.SetConfiguration(api.AwaitingCommitmentKey)
		a.log.Info("configuration kept on the volume; waiting for the commitment key to be delivered again")
		return
	}
	reg, verifier, err := a.configure(nil)
	if err == nil {
		// Each of these brings back what an earlier call kept beside the
		// configuration, in the order a configure call applies them.
		for _, apply := range []func([]byte) (string, error){a.configureMail, a.configureSources, a.configureSignIn, a.configureStepUp} {
			if _, err = apply(nil); err != nil {
				break
			}
		}
	}
	if err != nil {
		// The kept configuration was read whole but does not bring the
		// register up (a pack the image no longer carries, say): the gate
		// stays armed and the next configure call decides.
		a.close()
		a.server.Fail(fmt.Errorf("restoring the kept configuration: %w", err))
		a.log.Error("could not restore the kept configuration; waiting for a configure call", "error", err)
		return
	}
	a.server.Ready(reg, verifier)
	a.server.SetConfiguration(api.ConfigurationRestored)
	a.log.Info("configuration restored from the volume")
	go a.resume(a.ctx, resumePause)
}

const (
	resumeAttempts = 8
	resumeMaxPause = 30 * time.Second
)

// resumePause is the wait after the first failed attempt; it doubles each
// time, up to resumeMaxPause.
var resumePause = time.Second

// resume tells the runtime a restored register is configured. The attested
// values the register sets are in the runtime's memory, which a restart
// empties, so they are published again first, the configuration fingerprint
// and the ledger root, each having succeeded in the same attempt: the gate is
// lifted only once the certificate carries both. The runtime answers only once it
// has finished loading the container, so the first attempts may fail; it
// keeps trying for a few minutes.
func (a *application) resume(ctx context.Context, pause time.Duration) {
	if a.manager == nil {
		return // off the platform: there is no gate to lift
	}
	for attempt := 1; ; attempt++ {
		// Both attested values, then the gate: a quiet register issues no
		// scheduled checkpoint, so nothing else would publish the root again.
		err := a.publishConfiguration(ctx, a.ck)
		if err == nil {
			err = a.republishRoot(ctx)
		}
		if err == nil {
			err = a.manager.ConfigComplete(ctx)
		}
		if err == nil {
			a.log.Info("the runtime serves the restored register again")
			return
		}
		if attempt == resumeAttempts {
			a.log.Error("could not tell the runtime the configuration was restored; it answers 503 until a configure call", "error", err)
			return
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(pause):
		}
		pause = min(pause*2, resumeMaxPause)
	}
}

// reconfigure takes what a configure call says about the register itself
// while it is running. Its tenant and commitment key are fixed for the life
// of the store. A new pack or checkpoint interval is checked, kept, and
// applies at the next restart: the running register keeps the pack it
// opened with.
func (a *application) reconfigure(document []byte) (string, error) {
	var doc configuration
	if len(document) > 0 {
		if err := json.Unmarshal(document, &doc); err != nil {
			return "", fmt.Errorf("configuration: %w", err)
		}
	}
	if doc.Tenant == "" && doc.CommitmentKey == "" && len(doc.Pack) == 0 && doc.PackRef == "" && doc.CheckpointInterval == "" {
		return "", nil
	}
	a.savedMu.Lock()
	defer a.savedMu.Unlock()
	if a.saved == nil {
		return "", nil // a register that configures itself keeps nothing
	}
	if doc.Tenant != "" && doc.Tenant != a.saved.Tenant {
		return "", fmt.Errorf("configuration: the tenant is %s for as long as this store exists", a.saved.Tenant)
	}
	if doc.CommitmentKey != "" {
		raw, err := hex.DecodeString(doc.CommitmentKey)
		if err != nil || len(raw) != 32 {
			return "", errors.New("configuration: commitment_key must be 64 hex characters")
		}
		var ck [32]byte
		copy(ck[:], raw)
		if subtle.ConstantTimeCompare(keys.Fingerprint(ck), keys.Fingerprint(a.ck)) != 1 {
			return "", errors.New("configuration: this register keeps the commitment key it opened its store with")
		}
	}
	next := *a.saved
	if len(doc.Pack) > 0 || doc.PackRef != "" {
		next.Pack, next.PackRef = doc.Pack, doc.PackRef
	}
	if doc.CheckpointInterval != "" {
		if d, err := time.ParseDuration(doc.CheckpointInterval); err != nil || d <= 0 {
			return "", fmt.Errorf("configuration: checkpoint_interval %q is not a duration", doc.CheckpointInterval)
		}
		next.CheckpointInterval = doc.CheckpointInterval
	}
	if next.PackRef == a.saved.PackRef && bytes.Equal(next.Pack, a.saved.Pack) && next.CheckpointInterval == a.saved.CheckpointInterval {
		return "unchanged", nil
	}
	// A pack that would not load is refused now, not found at the restart.
	packDoc, err := a.resolvePack(next.document())
	if err != nil {
		return "", err
	}
	if _, err := pack.Load(packDoc); err != nil {
		return "", err
	}
	if err := next.save(a.cfg.DataDir); err != nil {
		return "", err
	}
	a.saved = &next
	return "kept: applies at the next restart", nil
}
