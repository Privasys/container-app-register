// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE.

package register_test

import (
	"encoding/json"
	"os"
	"strings"
	"testing"

	"github.com/Privasys/container-app-register/internal/register"
)

// packWithEffects is the car register with some workflows' effects
// replaced.
func packWithEffects(t *testing.T, effects map[string][]any) []byte {
	t.Helper()
	raw, err := os.ReadFile(packPath)
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	for _, wf := range doc["workflows"].([]any) {
		wf := wf.(map[string]any)
		if e, ok := effects[wf["name"].(string)]; ok {
			wf["effects"] = e
		}
	}
	out, _ := json.Marshal(doc)
	return out
}

// A workflow that writes a record and then sets its status keeps what
// it wrote: the status change is a version on top of the update, not
// on top of the version the update replaced.
func TestSetStatusAfterAnUpdateKeepsTheUpdate(t *testing.T) {
	h := newHarnessWith(t, t.TempDir(), packWithEffects(t, map[string][]any{
		"correction": {
			map[string]any{"type": "record"},
			map[string]any{"type": "set_status", "status": "stolen"},
		},
	}))
	clerk := h.principal("clerk-1", "clerk")
	registrar := h.principal("registrar-1", "registrar")
	vehicle := h.vehicleByVIN("WVWZZZ1JZXW000001")
	before, err := h.reg.GetObject(registrar, vehicle)
	if err != nil {
		t.Fatal(err)
	}

	corrected := map[string]any{}
	for k, v := range before.Version.Payload {
		corrected[k] = v
	}
	corrected["colour"] = "green"
	h.tick()
	out, err := h.reg.Propose(clerk, "correction", register.ProposeRequest{
		ObjectID: vehicle, Payload: corrected,
		Evidence: map[string]string{"correction_evidence": strings.Repeat("b", 64)},
	})
	if err != nil {
		t.Fatalf("propose: %v", err)
	}
	h.tick()
	if _, err := h.reg.Decide(registrar, out.Task.ID, register.Decision{Approve: true}); err != nil {
		t.Fatalf("decide: %v", err)
	}

	after, err := h.reg.GetObject(registrar, vehicle)
	if err != nil {
		t.Fatal(err)
	}
	if after.Object.Status != "stolen" || after.Version.Status != "stolen" {
		t.Errorf("status %q (version %q), want stolen", after.Object.Status, after.Version.Status)
	}
	if after.Version.Payload["colour"] != "green" {
		t.Errorf("the status change dropped the update: colour %v", after.Version.Payload["colour"])
	}
	if after.Object.HeadVersion != before.Object.HeadVersion+2 {
		t.Errorf("head version %d, want %d", after.Object.HeadVersion, before.Object.HeadVersion+2)
	}
	history, err := h.reg.History(registrar, vehicle)
	if err != nil {
		t.Fatal(err)
	}
	if len(history) < 2 || history[1].Version.Payload["colour"] != "green" || history[1].Version.Status != before.Object.Status {
		t.Errorf("the update is not its own version under the status change: %+v", history[1].Version)
	}
}

// A record created and given a status in the same act is sealed under
// one key, and its second version follows its first.
func TestSetStatusOnARecordCreatedInTheSameAct(t *testing.T) {
	h := newHarnessWith(t, t.TempDir(), packWithEffects(t, map[string][]any{
		"register_owner": {
			map[string]any{"type": "record"},
			map[string]any{"type": "set_status", "status": "closed"},
		},
	}))
	registrar := h.principal("registrar-1", "registrar")
	h.tick()
	out, err := h.reg.Propose(registrar, "register_owner", register.ProposeRequest{
		Payload: map[string]any{
			"reference": "PTY-9998", "kind": "person", "country": "FR",
			"name": "Ada Example", "address": "1 rue Exemple, 75001 Paris",
			"email": "ada@example.invalid", "date_of_birth": "1990-01-01",
		},
	})
	if err != nil {
		t.Fatalf("register an owner: %v", err)
	}
	if out.ObjectID == "" {
		t.Fatalf("the proposal produced no record: %+v", out.Task)
	}
	got, err := h.reg.GetObject(registrar, out.ObjectID)
	if err != nil {
		t.Fatal(err)
	}
	if got.Object.Status != "closed" || got.Object.HeadVersion != 2 {
		t.Errorf("status %q at version %d, want closed at 2", got.Object.Status, got.Object.HeadVersion)
	}
	if got.Version.Payload["name"] != "Ada Example" {
		t.Errorf("the second version cannot be read: %+v", got.Version.Payload)
	}
	history, err := h.reg.History(registrar, out.ObjectID)
	if err != nil {
		t.Fatal(err)
	}
	if len(history) != 2 || history[1].Version.Payload["name"] != "Ada Example" {
		t.Errorf("the first version cannot be read: %+v", history)
	}
}
