// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE.

package register

import (
	"fmt"
	"sort"
	"sync"

	"github.com/Privasys/container-app-register/internal/auth"
	"github.com/Privasys/container-app-register/internal/model"
	"github.com/Privasys/container-app-register/internal/pack"
	"github.com/Privasys/container-app-register/internal/store"
)

// PresenceTTL is how long, in seconds, a person stays shown on a proposal
// after their last heartbeat. The page sends one every minute while the
// proposal is open, so a missed beat does not drop them.
const PresenceTTL = 120

// maxPresence bounds the people the register remembers across every
// proposal. At the bound, the entry heard from longest ago makes room.
const maxPresence = 10000

// maxPresencePerPerson bounds the proposals one person is shown on at
// once. At the bound, the one they beat longest ago makes room, so one
// person cannot push everyone else off the board.
const maxPresencePerPerson = 50

// presenceBoard remembers who has which proposal open. It lives in memory
// only: it is never written to the ledger or the store, a restart forgets
// it, and it blocks no one. The zero value is ready to use.
type presenceBoard struct {
	mu     sync.Mutex
	tasks  map[string]map[string]*presenceEntry
	count  int
	perSub map[string]int
}

type presenceEntry struct {
	model.Presence
	last int64
}

// beat records that sub has the task open at now.
func (b *presenceBoard) beat(taskID, sub, display string, now int64) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.tasks == nil {
		b.tasks = map[string]map[string]*presenceEntry{}
		b.perSub = map[string]int{}
	}
	if e, ok := b.tasks[taskID][sub]; ok && now < e.last+PresenceTTL {
		e.last, e.Display = now, display
		return
	}
	b.removeLocked(taskID, sub)
	if b.perSub[sub] >= maxPresencePerPerson {
		b.evictOldestOfLocked(sub)
	}
	if b.count >= maxPresence {
		b.sweepLocked(now)
	}
	if b.count >= maxPresence {
		b.evictOldestLocked()
	}
	people := b.tasks[taskID]
	if people == nil {
		people = map[string]*presenceEntry{}
		b.tasks[taskID] = people
	}
	people[sub] = &presenceEntry{Presence: model.Presence{Sub: sub, Display: display, Since: now}, last: now}
	b.count++
	b.perSub[sub]++
}

// evictOldestOfLocked forgets the proposal sub beat longest ago.
func (b *presenceBoard) evictOldestOfLocked(sub string) {
	var oldTask string
	var oldest int64
	found := false
	for taskID, people := range b.tasks {
		if e, ok := people[sub]; ok && (!found || e.last < oldest) {
			oldTask, oldest, found = taskID, e.last, true
		}
	}
	if found {
		b.removeLocked(oldTask, sub)
	}
}

// leave forgets that sub has the task open.
func (b *presenceBoard) leave(taskID, sub string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.removeLocked(taskID, sub)
}

// others lists who has the task open at now, but for sub, earliest first.
func (b *presenceBoard) others(taskID, sub string, now int64) []model.Presence {
	b.mu.Lock()
	defer b.mu.Unlock()
	var out []model.Presence
	for who, e := range b.tasks[taskID] {
		if now >= e.last+PresenceTTL {
			b.removeLocked(taskID, who)
			continue
		}
		if who != sub {
			out = append(out, e.Presence)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Since != out[j].Since {
			return out[i].Since < out[j].Since
		}
		return out[i].Sub < out[j].Sub
	})
	return out
}

func (b *presenceBoard) removeLocked(taskID, sub string) {
	people := b.tasks[taskID]
	if _, ok := people[sub]; !ok {
		return
	}
	delete(people, sub)
	b.count--
	if b.perSub[sub]--; b.perSub[sub] <= 0 {
		delete(b.perSub, sub)
	}
	if len(people) == 0 {
		delete(b.tasks, taskID)
	}
}

func (b *presenceBoard) sweepLocked(now int64) {
	for taskID, people := range b.tasks {
		for sub, e := range people {
			if now >= e.last+PresenceTTL {
				b.removeLocked(taskID, sub)
			}
		}
	}
}

func (b *presenceBoard) evictOldestLocked() {
	var oldTask, oldSub string
	var oldest int64
	found := false
	for taskID, people := range b.tasks {
		for sub, e := range people {
			if !found || e.last < oldest {
				oldTask, oldSub, oldest, found = taskID, sub, e.last, true
			}
		}
	}
	if found {
		b.removeLocked(oldTask, oldSub)
	}
}

// mayDecide reports whether the caller is an approver of the workflow:
// the same rule a decision is checked against, before the rules that
// concern one proposal in particular.
func mayDecide(p *auth.Principal, wf *pack.Workflow) bool {
	return wf != nil && p.CanOn(auth.PermApprove, wf.Name) && containsString(wf.ApproveRoles, p.Acting)
}

// mayDecideThis adds the rules of one proposal that Decide checks before
// its state: a proposer may not decide their own where the workflow asks
// for independence.
func mayDecideThis(p *auth.Principal, wf *pack.Workflow, proposerSub string) bool {
	return mayDecide(p, wf) && !(wf.Independence && proposerSub == p.Sub)
}

// TaskPresence is the answer to a heartbeat or a leave: who else has the
// proposal open.
type TaskPresence struct {
	Presence []model.Presence `json:"presence"`
}

// Heartbeat says the caller has a proposal open. The page sends one every
// minute while it is open; the caller is shown to the proposal's other
// approvers until PresenceTTL seconds after the last. Only someone who may
// decide the proposal may send one, while it awaits a decision. Nothing is
// reserved: anyone who may decide the proposal still can.
func (r *Register) Heartbeat(p *auth.Principal, taskID string) (*TaskPresence, error) {
	wf, task, err := r.presenceWorkflow(p, taskID)
	if err != nil {
		return nil, err
	}
	if !mayDecide(p, wf) {
		return nil, fmt.Errorf("%s may not decide %s", p.Refusal(), wf.Name)
	}
	if !mayDecideThis(p, wf, task.ProposerSub) {
		return nil, fmt.Errorf("separation of duties: %s proposed this and may not also decide it", p.Sub)
	}
	if task.State != model.TaskAwaitingReview {
		return nil, fmt.Errorf("this proposal is %s and is not awaiting a decision", task.State)
	}
	now := r.now()
	r.presence.beat(taskID, p.Sub, clip(orDefault(p.Display, p.Sub), 255), now)
	return &TaskPresence{Presence: nonNil(r.presence.others(taskID, p.Sub, now))}, nil
}

// LeaveTask says the caller has closed a proposal, so they stop being
// shown on it at once rather than when their last heartbeat expires.
func (r *Register) LeaveTask(p *auth.Principal, taskID string) (*TaskPresence, error) {
	wf, task, err := r.presenceWorkflow(p, taskID)
	if err != nil {
		return nil, err
	}
	r.presence.leave(taskID, p.Sub)
	out := &TaskPresence{Presence: []model.Presence{}}
	if mayDecideThis(p, wf, task.ProposerSub) && task.State == model.TaskAwaitingReview {
		out.Presence = nonNil(r.presence.others(taskID, p.Sub, r.now()))
	}
	return out, nil
}

// presenceTask is what presence needs of a proposal.
type presenceTask struct {
	State, ProposerSub string
}

// presenceWorkflow finds a proposal in the caller's tenant, and its
// workflow.
func (r *Register) presenceWorkflow(p *auth.Principal, taskID string) (*pack.Workflow, presenceTask, error) {
	rows, err := r.st.Query("SELECT tenant, workflow, state, proposer_sub FROM `tasks` WHERE id = " + store.Lit(taskID))
	if err != nil {
		return nil, presenceTask{}, err
	}
	if len(rows) == 0 || rows[0].Str("tenant") != p.Tenant {
		return nil, presenceTask{}, fmt.Errorf("no proposal %s", taskID)
	}
	wf := r.pk.Workflow(rows[0].Str("workflow"))
	if wf == nil {
		return nil, presenceTask{}, fmt.Errorf("this register no longer declares workflow %q", rows[0].Str("workflow"))
	}
	return wf, presenceTask{State: rows[0].Str("state"), ProposerSub: rows[0].Str("proposer_sub")}, nil
}

// showPresence fills in who else has the task open, for a caller who may
// decide it while it awaits a decision; anyone else sees none.
func (r *Register) showPresence(p *auth.Principal, task *model.Task) {
	if task.State != model.TaskAwaitingReview || !mayDecideThis(p, r.pk.Workflow(task.Workflow), task.ProposerSub) {
		task.Presence = nil
		return
	}
	task.Presence = r.presence.others(task.ID, p.Sub, r.now())
}

func nonNil(list []model.Presence) []model.Presence {
	if list == nil {
		return []model.Presence{}
	}
	return list
}
