// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE.

package api

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"testing"
	"time"

	"github.com/Privasys/container-app-register/internal/mail"
	"github.com/Privasys/container-app-register/internal/model"
	"github.com/Privasys/container-app-register/internal/register"
)

type fakeMailer struct {
	fail  int
	sent  []mail.Notification
	lists map[string][]string
}

func (f *fakeMailer) List(name string) []string { return f.lists[name] }

func (f *fakeMailer) SendNotification(_ context.Context, n mail.Notification) error {
	if f.fail > 0 {
		f.fail--
		return errors.New("graph unreachable")
	}
	f.sent = append(f.sent, n)
	return nil
}

func (f *fakeMailer) BaseURL() string { return "https://register.example.org" }

// One email per recipient, retried, with the record page the site names.
func TestNoticesAreSentToEachRecipient(t *testing.T) {
	_, srv, reg := newTestServer(t)
	srv.site = &Site{Records: map[string]string{"vehicle": "/vehicles/{key}"}}
	n := NewNoticeSender(srv, reg, slog.New(slog.NewTextHandler(io.Discard, nil)))
	fake := &fakeMailer{fail: 2}
	n.Mailer = func() NoticeMailer { return fake }
	n.Wait = func(int) time.Duration { return 0 }
	n.send(context.Background(), register.Notice{
		Template: "approved", Workflow: "first_registration", Event: "approved", Class: "vehicle", Key: "VF1 X",
		Recipients: []register.NoticeRecipient{{Sub: "a", Name: "Ana", Email: "ana@example.org"}, {Sub: "b", Email: "bo@example.org"}},
	})
	if len(fake.sent) != 2 || fake.sent[0].To != "ana@example.org" || fake.sent[0].Data["RecipientName"] != "Ana" ||
		fake.sent[0].Data["RecordURL"] != "https://register.example.org/vehicles/VF1%20X" {
		t.Fatalf("sent %+v", fake.sent)
	}

	// Without a sender, nothing is attempted and nothing fails.
	n.Mailer = func() NoticeMailer { return nil }
	n.send(context.Background(), register.Notice{Template: "approved", Recipients: []register.NoticeRecipient{{Email: "ana@example.org"}}})
}

// A checkpoint goes to the members named and to the addresses of the lists,
// each once, with the signed checkpoint attached; it is not recorded.
func TestCheckpointNoticesGoToListsWithTheCheckpoint(t *testing.T) {
	_, srv, reg := newTestServer(t)
	n := NewNoticeSender(srv, reg, slog.New(slog.NewTextHandler(io.Discard, nil)))
	fake := &fakeMailer{lists: map[string][]string{"checkpoint-keepers": {"keeper@example.org", "olga@example.org"}}}
	n.Mailer = func() NoticeMailer { return fake }
	n.Wait = func(int) time.Duration { return 0 }
	signed := &model.SignedCheckpoint{
		Checkpoint: model.Checkpoint{Register: "vehicles", Version: 42, Root: "ab", IssuedAt: 1765720800, Reason: "scheduled"},
		KeyID:      "k1", Algorithm: "ed25519", Signature: "c2ln",
	}
	n.send(context.Background(), register.Notice{
		Template: "checkpoint", Workflow: "checkpoint", Event: "scheduled", At: 1765720800, Checkpoint: signed,
		Lists: []string{"checkpoint-keepers"}, Recipients: []register.NoticeRecipient{{Sub: "o", Name: "Olga", Email: "olga@example.org"}},
	})
	if len(fake.sent) != 2 || fake.sent[0].To != "olga@example.org" || fake.sent[1].To != "keeper@example.org" {
		t.Fatalf("sent to %+v", fake.sent)
	}
	files := fake.sent[1].Attachments
	if len(files) != 1 || files[0].Name != "vehicles-checkpoint-2025-12-14-v42.json" || files[0].ContentType != "application/json" {
		t.Fatalf("attachments %+v", files)
	}
	var back model.SignedCheckpoint
	if err := json.Unmarshal(files[0].Content, &back); err != nil || back.Signature != "c2ln" || back.Checkpoint.Version != 42 {
		t.Fatalf("the attachment is not the signed checkpoint: %+v %v", back, err)
	}
	if cp, ok := fake.sent[1].Data["Checkpoint"].(map[string]any); !ok || cp["Version"] != uint64(42) {
		t.Fatalf("template data %+v", fake.sent[1].Data["Checkpoint"])
	}
}
