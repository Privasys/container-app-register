// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE.

package register_test

import (
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Privasys/container-app-register/internal/model"
	"github.com/Privasys/container-app-register/internal/register"
)

// proposeForReview leaves one first registration awaiting a registrar.
func proposeForReview(t *testing.T, h *harness) string {
	t.Helper()
	out, err := h.reg.Propose(h.principal("clerk-1", "clerk"), "first_registration", register.ProposeRequest{
		Payload:  newVehicle("VF3CCHMZ3PT000010", "CC-789-CC"),
		Evidence: map[string]string{"proof_of_conformity": strings.Repeat("a", 64)},
	})
	if err != nil {
		t.Fatalf("propose: %v", err)
	}
	if out.Task.State != model.TaskAwaitingReview {
		t.Fatalf("expected review, got %s", out.Task.State)
	}
	return out.Task.ID
}

func presentSubs(list []model.Presence) []string {
	out := make([]string, 0, len(list))
	for _, e := range list {
		out = append(out, e.Sub)
	}
	return out
}

func TestTwoApproversSeeEachOther(t *testing.T) {
	h := newHarness(t)
	id := proposeForReview(t, h)
	first := h.principal("registrar-1", "registrar")
	second := h.principal("registrar-2", "registrar")

	opened := h.now.Unix()
	beat, err := h.reg.Heartbeat(first, id)
	if err != nil {
		t.Fatalf("heartbeat: %v", err)
	}
	if len(beat.Presence) != 0 {
		t.Fatalf("the first to open it saw %v", presentSubs(beat.Presence))
	}

	h.now = h.now.Add(30 * time.Second)
	beat, err = h.reg.Heartbeat(second, id)
	if err != nil {
		t.Fatalf("heartbeat: %v", err)
	}
	if got := presentSubs(beat.Presence); len(got) != 1 || got[0] != "registrar-1" {
		t.Fatalf("the second heartbeat saw %v, want registrar-1", got)
	}
	if beat.Presence[0].Since != opened || beat.Presence[0].Display != "registrar-1" {
		t.Errorf("presence = %+v, want since %d and a display name", beat.Presence[0], opened)
	}

	task, err := h.reg.Task(first, id)
	if err != nil {
		t.Fatalf("task: %v", err)
	}
	if got := presentSubs(task.Presence); len(got) != 1 || got[0] != "registrar-2" {
		t.Errorf("the first registrar's task shows %v, want registrar-2 only", got)
	}
	tasks, err := h.reg.Tasks(second, model.TaskAwaitingReview, 50)
	if err != nil {
		t.Fatalf("tasks: %v", err)
	}
	found := false
	for _, task := range tasks {
		if task.ID == id {
			found = true
			if got := presentSubs(task.Presence); len(got) != 1 || got[0] != "registrar-1" {
				t.Errorf("the second registrar's list shows %v, want registrar-1 only", got)
			}
		}
	}
	if !found {
		t.Fatal("the proposal is not in the list")
	}

	// Presence reserves nothing: the other approver can still decide.
	h.tick()
	if _, err := h.reg.Decide(second, id, register.Decision{Approve: true}); err != nil {
		t.Fatalf("decide while another has it open: %v", err)
	}
}

func TestPresenceIsForApproversOnly(t *testing.T) {
	h := newHarness(t)
	id := proposeForReview(t, h)
	clerk := h.principal("clerk-1", "clerk")
	auditor := h.principal("auditor-1", "auditor")
	registrar := h.principal("registrar-1", "registrar")

	if _, err := h.reg.Heartbeat(registrar, id); err != nil {
		t.Fatalf("heartbeat: %v", err)
	}
	for _, p := range []string{"clerk", "auditor"} {
		who := clerk
		if p == "auditor" {
			who = auditor
		}
		if _, err := h.reg.Heartbeat(who, id); err == nil || !strings.Contains(err.Error(), "may not") {
			t.Errorf("a %s's heartbeat: err = %v, want refused", p, err)
		}
		task, err := h.reg.Task(who, id)
		if err != nil {
			t.Fatalf("%s reads the task: %v", p, err)
		}
		if len(task.Presence) != 0 {
			t.Errorf("a %s sees presence %v", p, presentSubs(task.Presence))
		}
	}
	tasks, err := h.reg.Tasks(clerk, "", 50)
	if err != nil {
		t.Fatalf("tasks: %v", err)
	}
	for _, task := range tasks {
		if len(task.Presence) != 0 {
			t.Errorf("the clerk's list shows presence %v", presentSubs(task.Presence))
		}
	}
	if _, err := h.reg.Heartbeat(registrar, "no-such-task"); err == nil || !strings.HasPrefix(err.Error(), "no proposal") {
		t.Errorf("a heartbeat on no proposal: err = %v", err)
	}
}

func TestPresenceExpiresTwoMinutesAfterTheLastHeartbeat(t *testing.T) {
	h := newHarness(t)
	id := proposeForReview(t, h)
	first := h.principal("registrar-1", "registrar")
	second := h.principal("registrar-2", "registrar")

	if _, err := h.reg.Heartbeat(first, id); err != nil {
		t.Fatalf("heartbeat: %v", err)
	}
	opened := h.now.Unix()
	// A heartbeat a minute later keeps the first registrar shown, from
	// the time they opened it.
	h.now = h.now.Add(time.Minute)
	if _, err := h.reg.Heartbeat(first, id); err != nil {
		t.Fatalf("heartbeat: %v", err)
	}
	h.now = h.now.Add(2*time.Minute - time.Second)
	task, err := h.reg.Task(second, id)
	if err != nil {
		t.Fatalf("task: %v", err)
	}
	if len(task.Presence) != 1 || task.Presence[0].Since != opened {
		t.Fatalf("just under two minutes after the last heartbeat: %+v", task.Presence)
	}
	h.now = h.now.Add(time.Second)
	task, err = h.reg.Task(second, id)
	if err != nil {
		t.Fatalf("task: %v", err)
	}
	if len(task.Presence) != 0 {
		t.Fatalf("two minutes after the last heartbeat: %v", presentSubs(task.Presence))
	}

	// Opening it again starts afresh.
	if _, err := h.reg.Heartbeat(first, id); err != nil {
		t.Fatalf("heartbeat: %v", err)
	}
	task, _ = h.reg.Task(second, id)
	if len(task.Presence) != 1 || task.Presence[0].Since != h.now.Unix() {
		t.Errorf("reopened: %+v", task.Presence)
	}
}

func TestLeavingClearsPresence(t *testing.T) {
	h := newHarness(t)
	id := proposeForReview(t, h)
	first := h.principal("registrar-1", "registrar")
	second := h.principal("registrar-2", "registrar")

	if _, err := h.reg.Heartbeat(first, id); err != nil {
		t.Fatalf("heartbeat: %v", err)
	}
	if _, err := h.reg.Heartbeat(second, id); err != nil {
		t.Fatalf("heartbeat: %v", err)
	}
	left, err := h.reg.LeaveTask(first, id)
	if err != nil {
		t.Fatalf("leave: %v", err)
	}
	if got := presentSubs(left.Presence); len(got) != 1 || got[0] != "registrar-2" {
		t.Errorf("leaving answered %v, want registrar-2", got)
	}
	task, err := h.reg.Task(second, id)
	if err != nil {
		t.Fatalf("task: %v", err)
	}
	if len(task.Presence) != 0 {
		t.Errorf("after leaving, the other sees %v", presentSubs(task.Presence))
	}
	// Leaving twice is harmless.
	if _, err := h.reg.LeaveTask(first, id); err != nil {
		t.Errorf("leave again: %v", err)
	}
}

func TestPresenceIsSafeForConcurrentUse(t *testing.T) {
	h := newHarness(t)
	id := proposeForReview(t, h)
	var wg sync.WaitGroup
	for i := range 8 {
		p := h.principal(fmt.Sprintf("registrar-%d", i), "registrar")
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range 20 {
				if _, err := h.reg.Heartbeat(p, id); err != nil {
					t.Errorf("heartbeat: %v", err)
					return
				}
				if _, err := h.reg.Task(p, id); err != nil {
					t.Errorf("task: %v", err)
					return
				}
			}
			if _, err := h.reg.LeaveTask(p, id); err != nil {
				t.Errorf("leave: %v", err)
			}
		}()
	}
	wg.Wait()
	task, err := h.reg.Task(h.principal("registrar-x", "registrar"), id)
	if err != nil {
		t.Fatalf("task: %v", err)
	}
	if len(task.Presence) != 0 {
		t.Errorf("everyone left, yet %v remain", presentSubs(task.Presence))
	}
}
