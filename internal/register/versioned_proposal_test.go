// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE.

package register_test

import (
	"encoding/json"
	"errors"
	"os"
	"strings"
	"testing"

	"github.com/Privasys/container-app-register/internal/model"
	"github.com/Privasys/container-app-register/internal/register"
)

const sparePlateVIN = "WVWZZZ1JZXW000001"

// versionedPack adds two automatically decided changes to a vehicle:
// one issues a spare plate, the other names an existing owner. Both
// create their companion record only when its key is new.
func versionedPack(t *testing.T) []byte {
	t.Helper()
	raw, err := os.ReadFile(packPath)
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	var more []any
	if err := json.Unmarshal([]byte(`[
	  {"name": "issue_spare_plate", "title": "Issue a spare plate", "class": "vehicle", "action": "update",
	   "propose_roles": ["registrar"], "approve_roles": ["registrar"], "auto_approve": true,
	   "message": "Spare plate {{value.number}} for {{object.natural_key}}",
	   "input": {"type": "object", "additionalProperties": false, "required": ["number"],
	     "properties": {"number": {"type": "object", "additionalProperties": false, "required": ["value"],
	       "properties": {"value": {"type": "string", "maxLength": 16}}}}},
	   "effects": [{"type": "create_object", "class": "plate", "optional": true,
	     "payload": {"number": "{{value.number}}", "vehicle_id": "{{object.id}}", "issued_on": "{{today}}", "retired_on": ""}}]},
	  {"name": "name_keeper", "title": "Name the keeper", "class": "vehicle", "action": "update",
	   "propose_roles": ["registrar"], "approve_roles": ["registrar"], "auto_approve": true,
	   "message": "Keeper {{value.reference}} for {{object.natural_key}}",
	   "input": {"type": "object", "additionalProperties": false, "required": ["reference"],
	     "properties": {"reference": {"type": "string", "maxLength": 32}}},
	   "effects": [{"type": "create_object", "class": "owner", "optional": true,
	     "payload": {"reference": "{{value.reference}}"}}]}
	]`), &more); err != nil {
		t.Fatal(err)
	}
	doc["workflows"] = append(doc["workflows"].([]any), more...)
	out, _ := json.Marshal(doc)
	return out
}

func headVersion(t *testing.T, h *harness, id string) uint64 {
	t.Helper()
	view, err := h.reg.GetObject(h.principal("registrar-1", "registrar"), id)
	if err != nil {
		t.Fatal(err)
	}
	return view.Object.HeadVersion
}

func transactions(t *testing.T, h *harness) int64 {
	t.Helper()
	s, err := h.reg.Status()
	if err != nil {
		t.Fatal(err)
	}
	return s.Transactions
}

func platesNumbered(t *testing.T, h *harness, number string) int {
	t.Helper()
	plates, err := h.reg.ListObjects(h.principal("registrar-1", "registrar"), register.ListFilter{Class: "plate", Search: number})
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, p := range plates {
		if p.NaturalKey == number {
			n++
		}
	}
	return n
}

func sparePlate(number string, version uint64, vehicle string) register.ProposeRequest {
	return register.ProposeRequest{
		ObjectID: vehicle, ExpectedVersion: &version,
		Payload: map[string]any{"number": map[string]any{"value": number}},
	}
}

func TestExpectedVersionAppliesOnceAndRepeatsTheOutcome(t *testing.T) {
	h := newHarnessWith(t, t.TempDir(), versionedPack(t))
	registrar := h.principal("registrar-1", "registrar")
	vehicle := h.vehicleByVIN(sparePlateVIN)
	req := sparePlate("SP-100-AA", headVersion(t, h, vehicle), vehicle)

	h.tick()
	first, err := h.reg.Propose(registrar, "issue_spare_plate", req)
	if err != nil {
		t.Fatalf("propose: %v", err)
	}
	if first.Task.State != model.TaskApproved || first.Applied == nil {
		t.Fatalf("expected an automatic approval, got %s", first.Task.State)
	}
	// value.* reads the envelope's value, so the plate and the summary
	// carry the number rather than the envelope.
	if want := "Spare plate SP-100-AA for " + sparePlateVIN; first.Applied.Envelope.Summary() != want {
		t.Errorf("summary = %q, want %q", first.Applied.Envelope.Summary(), want)
	}
	if platesNumbered(t, h, "SP-100-AA") != 1 {
		t.Fatal("the spare plate was not created")
	}

	before := transactions(t, h)
	h.tick()
	again, err := h.reg.Propose(registrar, "issue_spare_plate", req)
	if err != nil {
		t.Fatalf("identical retry: %v", err)
	}
	if again.Task.ID != first.Task.ID || again.Applied == nil || again.Applied.TxID != first.Applied.TxID {
		t.Errorf("an identical retry should return the earlier outcome: %+v", again.Task)
	}
	if transactions(t, h) != before {
		t.Error("an identical retry recorded something")
	}
}

func TestExpectedVersionRefusesAStaleRecord(t *testing.T) {
	h := newHarnessWith(t, t.TempDir(), versionedPack(t))
	registrar := h.principal("registrar-1", "registrar")
	police := h.principal("police-1", "police")
	vehicle := h.vehicleByVIN(sparePlateVIN)
	reviewed := headVersion(t, h, vehicle)

	h.tick()
	if _, err := h.reg.Propose(police, "flag_stolen", register.ProposeRequest{
		ObjectID: vehicle, Payload: map[string]any{"report_reference": "PR-1"},
	}); err != nil {
		t.Fatalf("flag stolen: %v", err)
	}

	before := transactions(t, h)
	h.tick()
	_, err := h.reg.Propose(registrar, "issue_spare_plate", sparePlate("SP-200-AA", reviewed, vehicle))
	if !errors.Is(err, register.ErrStaleRecord) {
		t.Fatalf("expected a stale record, got %v", err)
	}
	if transactions(t, h) != before || platesNumbered(t, h, "SP-200-AA") != 0 {
		t.Error("a stale proposal recorded something")
	}

	h.tick()
	if _, err := h.reg.Propose(registrar, "issue_spare_plate", sparePlate("SP-200-AA", headVersion(t, h, vehicle), vehicle)); err != nil {
		t.Fatalf("the current version should apply: %v", err)
	}
}

func TestExpectedVersionIsOnlyForAutomaticChanges(t *testing.T) {
	h := newHarnessWith(t, t.TempDir(), versionedPack(t))
	registrar := h.principal("registrar-1", "registrar")
	vehicle := h.vehicleByVIN(sparePlateVIN)
	version := headVersion(t, h, vehicle)

	// A workflow a person decides.
	h.tick()
	if _, err := h.reg.Propose(registrar, "correction", register.ProposeRequest{ObjectID: vehicle, ExpectedVersion: &version, Payload: newVehicle(sparePlateVIN, "AA-123-AA"),
		Evidence: map[string]string{"correction_evidence": strings.Repeat("a", 64)}}); err == nil ||
		!strings.Contains(err.Error(), "expected_version") {
		t.Errorf("a reviewed workflow should refuse expected_version: %v", err)
	}
	// A proposal with no record to compare against.
	req := sparePlate("SP-300-AA", version, "")
	if _, err := h.reg.Propose(registrar, "issue_spare_plate", req); err == nil {
		t.Error("expected_version without a record should be refused")
	}
	// The reviewed version is the register's to record, not the caller's.
	req = sparePlate("SP-300-AA", version, vehicle)
	req.ExpectedVersion = nil
	req.Refs = []model.Ref{{Type: model.RefRelates, Target: "reviewed-version:1"}}
	if _, err := h.reg.Propose(registrar, "issue_spare_plate", req); err == nil {
		t.Error("a caller-supplied reviewed version should be refused")
	}
}

func TestOptionalCreateSkipsAnExistingKeyAndRefusesAnErasedOne(t *testing.T) {
	h := newHarnessWith(t, t.TempDir(), versionedPack(t))
	registrar := h.principal("registrar-1", "registrar")
	vehicle := h.vehicleByVIN(sparePlateVIN)

	// The seeded plate already exists: the change applies and leaves it.
	h.tick()
	out, err := h.reg.Propose(registrar, "issue_spare_plate", register.ProposeRequest{
		ObjectID: vehicle, Payload: map[string]any{"number": map[string]any{"value": "AA-123-AA"}},
	})
	if err != nil || out.Applied == nil {
		t.Fatalf("an existing key should be left as it is: %v", err)
	}
	if platesNumbered(t, h, "AA-123-AA") != 1 {
		t.Error("an existing plate was created again")
	}

	h.tick()
	if _, err := h.reg.Propose(registrar, "name_keeper", register.ProposeRequest{
		ObjectID: vehicle, Payload: map[string]any{"reference": "PTY-0001"},
	}); err != nil {
		t.Fatalf("an existing owner should be left as it is: %v", err)
	}

	h.tick()
	if _, err := h.reg.Erase(h.principal("dpo-1", "dpo"), register.ErasureRequest{
		ObjectID: h.ownerByReference("PTY-0001"), PolicyID: "P01", Reason: "test",
	}); err != nil {
		t.Fatalf("erase: %v", err)
	}
	h.tick()
	if _, err := h.reg.Propose(registrar, "name_keeper", register.ProposeRequest{
		ObjectID: vehicle, Payload: map[string]any{"reference": "PTY-0001"},
	}); err == nil || !strings.Contains(err.Error(), "erased") {
		t.Errorf("an erased owner should not be recreated: %v", err)
	}
}
