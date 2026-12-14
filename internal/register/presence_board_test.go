// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE.

package register

import (
	"fmt"
	"testing"
)

func TestPresenceBoardIsBounded(t *testing.T) {
	var b presenceBoard
	// Every beat falls within one PresenceTTL, so none has expired and the
	// bound alone decides what stays.
	for i := range maxPresence + 50 {
		b.beat(fmt.Sprintf("task-%d", i), fmt.Sprintf("registrar-%d", i%500), "Registrar", int64(i/100))
	}
	if b.count != maxPresence {
		t.Fatalf("the board holds %d, want at most %d", b.count, maxPresence)
	}
	// The entries heard from longest ago, the first hundred, made room.
	survivors := 0
	for i := range maxPresence + 50 {
		_, ok := b.tasks[fmt.Sprintf("task-%d", i)]
		switch {
		case i < 100 && ok:
			survivors++
		case i >= 100 && !ok:
			t.Fatalf("task-%d was evicted before an older entry", i)
		}
	}
	if survivors != 50 {
		t.Errorf("%d of the oldest hundred survived, want 50", survivors)
	}

	// Once the entries have expired, a new one sweeps them away.
	b.beat("fresh", "registrar-2", "Registrar", 1000)
	if b.count != 1 || len(b.tasks) != 1 {
		t.Errorf("after expiry the board holds %d entries over %d tasks", b.count, len(b.tasks))
	}
}

// One person beating many proposals makes room among their own, never by
// pushing someone else off.
func TestOnePersonCannotFillTheBoard(t *testing.T) {
	var b presenceBoard
	b.beat("task-other", "registrar-2", "Registrar", 0)
	for i := range maxPresencePerPerson + 10 {
		b.beat(fmt.Sprintf("task-%d", i), "registrar-1", "Registrar", int64(i))
	}
	if n := b.perSub["registrar-1"]; n != maxPresencePerPerson {
		t.Errorf("registrar-1 is on %d proposals, want %d", n, maxPresencePerPerson)
	}
	if _, ok := b.tasks["task-other"]["registrar-2"]; !ok {
		t.Error("another person was pushed off the board")
	}
	if _, ok := b.tasks["task-0"]; ok {
		t.Error("registrar-1's oldest proposal was kept")
	}
	if _, ok := b.tasks[fmt.Sprintf("task-%d", maxPresencePerPerson+9)]; !ok {
		t.Error("registrar-1's newest proposal was dropped")
	}
	if b.count != maxPresencePerPerson+1 {
		t.Errorf("the board holds %d", b.count)
	}
}
