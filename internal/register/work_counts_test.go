// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE.

package register_test

import (
	"encoding/json"
	"os"
	"testing"

	"github.com/Privasys/container-app-register/internal/pack"
	"github.com/Privasys/container-app-register/internal/register"
)

// A person who holds two roles reads, in one request, what waits under
// each, and the same numbers as when acting in either: as registrar, the
// proposals awaiting their decision; as police, the vehicles the pack
// counts as police work.
func TestWorkCountsForEveryHeldRole(t *testing.T) {
	raw, err := os.ReadFile(packPath)
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	doc["work_counts"] = []any{map[string]any{"role": "police", "name": "vehicles", "class": "vehicle"}}
	pk, _ := json.Marshal(doc)
	h := newHarnessWith(t, t.TempDir(), pk)

	for _, plate := range []string{"AA-111-AA", "BB-222-BB"} {
		fileVehicle(t, h, "clerk-1", plate)
	}
	both := h.principal("person-1", "registrar", "police")
	got, err := h.reg.WorkCounts(both)
	if err != nil {
		t.Fatal(err)
	}
	counts := map[string]register.RoleWork{}
	for _, w := range got.Roles {
		counts[w.Role] = w
	}
	if counts["registrar"].Review != 2 || counts["registrar"].Waiting != 2 {
		t.Errorf("registrar: %+v", counts["registrar"])
	}
	seeded, err := h.reg.ListObjects(h.principal("police-1", "police"), register.ListFilter{Class: "vehicle", Limit: 500})
	if err != nil {
		t.Fatal(err)
	}
	if counts["police"].Review != 0 || counts["police"].Records["vehicles"] != len(seeded) {
		t.Errorf("police: %+v, want the %d vehicles", counts["police"], len(seeded))
	}

	tasks, err := h.reg.Tasks(both, "awaiting_review", 10)
	if err != nil || len(tasks) != 2 {
		t.Fatalf("tasks %v %v", tasks, err)
	}
	h.tick()
	if _, err := h.reg.Decide(h.principal("registrar-1", "registrar"), tasks[0].ID, register.Decision{Approve: true}); err != nil {
		t.Fatal(err)
	}
	got, err = h.reg.WorkCounts(both)
	if err != nil {
		t.Fatal(err)
	}
	for _, w := range got.Roles {
		if w.Role == "police" && (w.Records["vehicles"] != len(seeded)+1 || w.Waiting != len(seeded)+1) {
			t.Errorf("police: %+v", w)
		}
		if w.Role == "registrar" && w.Review != 1 {
			t.Errorf("registrar: %+v", w)
		}
	}
	if got.Counterparty != 0 {
		t.Errorf("counterparty: %d", got.Counterparty)
	}
	// Acting as either role gives the same answer.
	again, err := h.reg.WorkCounts(h.principal("person-1", "police", "registrar"))
	if err != nil {
		t.Fatal(err)
	}
	a, _ := json.Marshal(got)
	b, _ := json.Marshal(again)
	if string(a) != string(b) {
		t.Errorf("acting differently changes the counts:\n%s\n%s", a, b)
	}
}

func fileVehicle(t *testing.T, h *harness, sub, plate string) {
	t.Helper()
	h.tick()
	if _, err := h.reg.Propose(h.principal(sub, "clerk"), "first_registration", register.ProposeRequest{
		Payload: map[string]any{"vin": "VF3CCHMZ3PT0000" + plate[:2], "make": "Peugeot", "model": "208",
			"year": float64(2024), "colour": "red", "fuel": "petrol", "engine_cc": float64(1199),
			"first_registration": "2024-06-01", "plate": plate},
		Evidence: map[string]string{"proof_of_conformity": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"},
	}); err != nil {
		t.Fatal(err)
	}
}

// A count that names a status or a property the class does not have is
// refused when the pack loads, not when someone asks for their counts.
func TestAWorkCountNamesWhatItsClassHas(t *testing.T) {
	raw, err := os.ReadFile(packPath)
	if err != nil {
		t.Fatal(err)
	}
	load := func(count map[string]any) error {
		var doc map[string]any
		if err := json.Unmarshal(raw, &doc); err != nil {
			t.Fatal(err)
		}
		doc["work_counts"] = []any{count}
		out, _ := json.Marshal(doc)
		_, err := pack.Load(out)
		return err
	}
	if err := load(map[string]any{"role": "police", "name": "vehicles", "class": "vehicle", "status": "no_such_status"}); err == nil {
		t.Error("a count with a status its class does not have loaded")
	}
	if err := load(map[string]any{"role": "police", "name": "vehicles", "class": "vehicle", "match": map[string]any{"no_such_property": "x"}}); err == nil {
		t.Error("a count matching a property its class does not query loaded")
	}
	if err := load(map[string]any{"role": "police", "name": "vehicles", "class": "vehicle"}); err != nil {
		t.Errorf("a plain count refused: %v", err)
	}
}
