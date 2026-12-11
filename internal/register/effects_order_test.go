// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE.

package register_test

import (
	"fmt"
	"testing"

	"github.com/Privasys/container-app-register/internal/register"
)

// The appointments pack with two workflows whose effects write one record
// twice: an amendment that also ends the appointment, and an appointment
// made and ended at once.
func carPackWithTwoEffectWorkflows(t *testing.T) []byte {
	return carPackWithAppointments(t, func(doc map[string]any) {
		doc["workflows"] = append(doc["workflows"].([]any),
			map[string]any{"name": "complete_appointment", "title": "Complete", "class": "driver_appointment", "action": "update",
				"propose_roles": []any{"registrar"}, "approve_roles": []any{"registrar"}, "auto_approve": true,
				"message": "Complete {{object.natural_key}}",
				"effects": []any{map[string]any{"type": "record"}, map[string]any{"type": "set_status", "status": "ceased"}}},
			map[string]any{"name": "appoint_and_cease", "title": "Appoint and cease", "class": "driver_appointment", "action": "create",
				"propose_roles": []any{"registrar"}, "approve_roles": []any{"registrar"}, "auto_approve": true,
				"message": "Appoint and cease {{payload.ref}}",
				"effects": []any{map[string]any{"type": "record"}, map[string]any{"type": "set_status", "status": "ceased"}}})
	})
}

// A workflow that updates a record and then sets its status keeps the
// update: the status is set on the version the update wrote.
func TestASetStatusAfterAnUpdateKeepsTheUpdate(t *testing.T) {
	h := newHarnessWith(t, t.TempDir(), carPackWithTwoEffectWorkflows(t))
	registrar := h.principal("registrar-1", "registrar")
	id := record(t, h, "appoint_driver", map[string]any{"ref": "DA-1", "fleet_number": "F-1"})

	h.tick()
	if _, err := h.reg.Propose(registrar, "complete_appointment", register.ProposeRequest{
		ObjectID: id, Payload: map[string]any{"ref": "DA-1", "fleet_number": "F-1", "ceased_on": "2026-12-10"},
	}); err != nil {
		t.Fatal(err)
	}
	head, err := h.reg.GetObject(registrar, id)
	if err != nil {
		t.Fatal(err)
	}
	if head.Version.Status != "ceased" || fmt.Sprint(head.Version.Payload["ceased_on"]) != "2026-12-10" {
		t.Fatalf("the head is %s with %v", head.Version.Status, head.Version.Payload)
	}

	// Two versions, in order: the update, then the status on it.
	history, err := h.reg.History(registrar, id)
	if err != nil {
		t.Fatal(err)
	}
	if len(history) != 3 {
		t.Fatalf("%d versions, want 3", len(history))
	}
	for i, want := range []struct {
		version  uint64
		status   string
		ceasedOn string
	}{{3, "ceased", "2026-12-10"}, {2, "current", "2026-12-10"}, {1, "current", "<nil>"}} {
		v := history[i].Version
		if v.Version != want.version || v.Status != want.status || fmt.Sprint(v.Payload["ceased_on"]) != want.ceasedOn {
			t.Errorf("version %d: %d %s %v", i, v.Version, v.Status, v.Payload)
		}
	}
}

// A record created and given another status by the same workflow is
// written twice, the second on the first.
func TestASetStatusAfterACreateBuildsOnIt(t *testing.T) {
	h := newHarnessWith(t, t.TempDir(), carPackWithTwoEffectWorkflows(t))
	registrar := h.principal("registrar-1", "registrar")
	id := record(t, h, "appoint_and_cease", map[string]any{"ref": "DA-2", "fleet_number": "F-1"})
	head, err := h.reg.GetObject(registrar, id)
	if err != nil {
		t.Fatal(err)
	}
	if head.Version.Status != "ceased" || head.Version.Version != 2 || fmt.Sprint(head.Version.Payload["ref"]) != "DA-2" {
		t.Fatalf("the head is version %d, %s, %v", head.Version.Version, head.Version.Status, head.Version.Payload)
	}
}

// A workflow that updates a link record and then closes it keeps the
// update: close_link writes its fields on the version the update wrote.
func TestACloseLinkAfterAnUpdateKeepsTheUpdate(t *testing.T) {
	pack := carPackWithAppointments(t, func(doc map[string]any) {
		doc["workflows"] = append(doc["workflows"].([]any),
			map[string]any{"name": "move_and_close", "title": "Move and close", "class": "driver_appointment", "action": "update",
				"propose_roles": []any{"registrar"}, "approve_roles": []any{"registrar"}, "auto_approve": true,
				"message": "Move and close {{object.natural_key}}",
				"effects": []any{map[string]any{"type": "record"}, map[string]any{"type": "close_link", "class": "driver_appointment",
					"match": map[string]any{"ref": "{{payload.ref}}"}, "set": map[string]any{"ceased_on": "2026-12-11"}, "status": "ceased"}}})
	})
	h := newHarnessWith(t, t.TempDir(), pack)
	registrar := h.principal("registrar-1", "registrar")
	id := record(t, h, "appoint_driver", map[string]any{"ref": "DA-3", "fleet_number": "F-1"})

	h.tick()
	if _, err := h.reg.Propose(registrar, "move_and_close", register.ProposeRequest{
		ObjectID: id, Payload: map[string]any{"ref": "DA-3", "fleet_number": "F-2"},
	}); err != nil {
		t.Fatal(err)
	}
	head, err := h.reg.GetObject(registrar, id)
	if err != nil {
		t.Fatal(err)
	}
	if head.Version.Version != 3 || head.Version.Status != "ceased" ||
		fmt.Sprint(head.Version.Payload["fleet_number"]) != "F-2" || fmt.Sprint(head.Version.Payload["ceased_on"]) != "2026-12-11" {
		t.Fatalf("the head is version %d, %s, %v", head.Version.Version, head.Version.Status, head.Version.Payload)
	}
}
