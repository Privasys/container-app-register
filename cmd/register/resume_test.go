// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE.

package main

import (
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Privasys/container-app-register/internal/api"
	"github.com/Privasys/container-app-register/internal/config"
	"github.com/Privasys/container-app-register/internal/keys"
	"github.com/Privasys/container-app-register/internal/platform"
)

// fakeManager records what the register asks of the platform's manager, in
// order, and refuses config-complete the first refusals times, as a manager
// still loading the container does.
type fakeManager struct {
	*httptest.Server
	mu       sync.Mutex
	calls    []string
	refusals int
	// roots counts the ledger root's publications; the second, the first
	// the resume makes after the one configuring makes, is refused, as a
	// manager that fails part-way through an attempt does.
	roots int
}

func newFakeManager(t *testing.T, refusals int) *fakeManager {
	m := &fakeManager{refusals: refusals}
	m.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		m.mu.Lock()
		defer m.mu.Unlock()
		if r.Header.Get("Authorization") != "Bearer container-token" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		switch {
		case strings.HasSuffix(r.URL.Path, "/attestation-extensions"):
			var body struct {
				OID string `json:"oid"`
			}
			_ = json.NewDecoder(r.Body).Decode(&body)
			if body.OID == platform.OIDLedgerRoot {
				m.roots++
			}
			if body.OID == platform.OIDLedgerRoot && m.roots == 2 {
				m.calls = append(m.calls, "extension "+body.OID+" refused")
				w.WriteHeader(http.StatusServiceUnavailable)
				return
			}
			m.calls = append(m.calls, "extension "+body.OID)
		case strings.HasSuffix(r.URL.Path, "/config-complete"):
			if m.refusals > 0 {
				m.refusals--
				m.calls = append(m.calls, "config-complete refused")
				w.WriteHeader(http.StatusConflict)
				return
			}
			m.calls = append(m.calls, "config-complete")
		}
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(m.Close)
	return m
}

func (m *fakeManager) seen() []string {
	m.mu.Lock()
	defer m.mu.Unlock()
	return append([]string(nil), m.calls...)
}

// registerApp is the application main builds, on a data directory that
// outlives it, as the sealed volume outlives a restart.
func registerApp(t *testing.T, dir string, manager *fakeManager) *application {
	t.Helper()
	cfg := &config.Config{DataDir: dir, Mode: config.ModeActive, DevAuth: true, Name: "register", Tenant: "default",
		CheckpointInterval: time.Hour}
	if manager != nil {
		cfg.ManagerURL, cfg.ContainerName, cfg.ContainerToken = manager.URL, "register", "container-token"
	}
	material, err := keys.Load(filepath.Join(dir, "keys"))
	if err != nil {
		t.Fatal(err)
	}
	app := &application{cfg: cfg, log: slog.Default(), material: material, server: api.NewServer(slog.Default())}
	s := app.server
	s.Configure, s.ConfigureCore = app.configure, app.reconfigure
	s.ConfigureMail, s.ConfigureSources, s.ConfigureSignIn, s.ConfigureStepUp = app.configureMail, app.configureSources, app.configureSignIn, app.configureStepUp
	t.Cleanup(app.close)
	return app
}

func carPack(t *testing.T) json.RawMessage {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "..", "packs", "car-register", "pack.json"))
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func configureOver(t *testing.T, app *application, body string) (int, map[string]any) {
	t.Helper()
	ts := httptest.NewServer(app.server.Handler())
	defer ts.Close()
	resp, err := http.Post(ts.URL+"/configure", "application/json", strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	var out map[string]any
	_ = json.Unmarshal(raw, &out)
	return resp.StatusCode, out
}

func health(t *testing.T, app *application) map[string]any {
	t.Helper()
	ts := httptest.NewServer(app.server.Handler())
	defer ts.Close()
	resp, err := http.Get(ts.URL + "/health")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var out map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&out)
	return out
}

func waitFor(t *testing.T, what string, done func() bool) {
	t.Helper()
	for deadline := time.Now().Add(10 * time.Second); time.Now().Before(deadline); time.Sleep(20 * time.Millisecond) {
		if done() {
			return
		}
	}
	t.Fatalf("timed out waiting for %s", what)
}

func configurationBody(t *testing.T, extra map[string]any) string {
	t.Helper()
	doc := map[string]any{"tenant": "gov", "pack": carPack(t), "checkpoint_interval": "2h"}
	for k, v := range extra {
		doc[k] = v
	}
	raw, _ := json.Marshal(doc)
	return string(raw)
}

func TestARestartedRegisterComesBackFromItsKeptConfiguration(t *testing.T) {
	old := resumePause
	resumePause = 10 * time.Millisecond
	t.Cleanup(func() { resumePause = old })
	dir := t.TempDir()

	first := registerApp(t, dir, nil)
	if status, out := configureOver(t, first, configurationBody(t, map[string]any{"client_id": "5c0f1e2d3b4a69788796a5b4c3d2e1f0"})); status != http.StatusOK {
		t.Fatalf("configure: %d %v", status, out)
	}
	if h := health(t, first); h["state"] != api.StateReady || h["configuration"] != api.ConfigurationByCall {
		t.Fatalf("after configure: %v", h)
	}
	first.close()

	// The restart: the manager is still loading the container, so the
	// first config-complete is refused and tried again.
	manager := newFakeManager(t, 2)
	again := registerApp(t, dir, manager)
	saved, err := loadSaved(dir)
	if err != nil || saved == nil || saved.Tenant != "gov" || saved.CommitmentKey != keys.SourceDerived || saved.CheckpointInterval != "2h" {
		t.Fatalf("kept %+v %v", saved, err)
	}
	again.saved = saved
	again.restore()
	if h := health(t, again); h["state"] != api.StateReady || h["configuration"] != api.ConfigurationRestored {
		t.Fatalf("after the restart: %v", h)
	}
	if again.reg == nil || again.reg.Options().Tenant != "gov" {
		t.Fatalf("restored with tenant %v", again.reg)
	}
	// The settings kept beside the configuration came back with it.
	if id := again.server.SignInClient.Load(); id == nil || *id != "5c0f1e2d3b4a69788796a5b4c3d2e1f0" {
		t.Errorf("the sign-in client did not come back: %v", id)
	}
	waitFor(t, "config-complete", func() bool {
		calls := manager.seen()
		return len(calls) > 0 && calls[len(calls)-1] == "config-complete"
	})
	// Every attempt to lift the gate comes straight after both attested
	// values were published in that attempt: the configuration fingerprint,
	// then the ledger root. The refused root kept that attempt from lifting.
	calls := manager.seen()
	for i, c := range calls {
		if strings.HasPrefix(c, "config-complete") && (i < 2 || calls[i-2] != "extension "+platform.OIDConfiguration || calls[i-1] != "extension "+platform.OIDLedgerRoot) {
			t.Errorf("the gate was asked to lift without both attested values just before: %v", calls)
		}
	}
	if !slices.Contains(calls, "extension "+platform.OIDLedgerRoot+" refused") {
		t.Errorf("the root was never refused, so the test proves nothing: %v", calls)
	}
}

func TestADeliveredKeyIsNeverKeptAndIsAskedForAgain(t *testing.T) {
	dir := t.TempDir()
	key := strings.Repeat("ab", 32)
	first := registerApp(t, dir, nil)
	if status, out := configureOver(t, first, configurationBody(t, map[string]any{"commitment_key": key})); status != http.StatusOK {
		t.Fatalf("configure: %d %v", status, out)
	}
	first.close()
	raw, err := os.ReadFile(filepath.Join(dir, savedFile))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(strings.ToLower(string(raw)), key) {
		t.Fatal("the delivered commitment key was written to the volume")
	}

	again := registerApp(t, dir, newFakeManager(t, 0))
	if again.saved, err = loadSaved(dir); err != nil || again.saved.CommitmentKey != keys.SourceDelivered {
		t.Fatalf("kept %+v %v", again.saved, err)
	}
	again.restore()
	if h := health(t, again); h["state"] != api.StateAwaitingConfiguration || h["configuration"] != api.AwaitingCommitmentKey {
		t.Fatalf("after the restart: %v", h)
	}

	// The wrong key is refused, and so is a call with none, which would
	// open the store with the derived key; the right one, alone, brings it
	// up with the kept tenant and pack.
	if status, _ := configureOver(t, again, `{"commitment_key":"`+strings.Repeat("cd", 32)+`"}`); status == http.StatusOK {
		t.Fatal("the wrong commitment key was accepted")
	}
	noKey := registerApp(t, dir, nil)
	noKey.saved, _ = loadSaved(dir)
	noKey.restore()
	if status, out := configureOver(t, noKey, `{}`); status == http.StatusOK || !strings.Contains(fmt.Sprint(out), "commitment key does not match") {
		t.Fatalf("a call without the delivered key: %d %v", status, out)
	}
	third := registerApp(t, dir, nil)
	third.saved, _ = loadSaved(dir)
	third.restore()
	if status, out := configureOver(t, third, `{"commitment_key":"`+key+`"}`); status != http.StatusOK {
		t.Fatalf("delivering the key again: %d %v", status, out)
	}
	if third.reg == nil || third.reg.Options().Tenant != "gov" {
		t.Fatal("the register did not come up with the kept tenant")
	}
}

func TestAnUnreadableKeptConfigurationStopsTheStart(t *testing.T) {
	good, _ := json.Marshal(savedConfiguration{Version: savedVersion, Tenant: "gov", PackRef: "car-register", CommitmentKey: keys.SourceDerived})
	for what, content := range map[string]string{
		"garbage":          "not json",
		"cut short":        string(good[:len(good)/2]),
		"an unknown field": strings.Replace(string(good), `"tenant"`, `"tenantt":"x","tenant"`, 1),
		"another version":  strings.Replace(string(good), `"version":1`, `"version":2`, 1),
		"no tenant":        strings.Replace(string(good), `"tenant":"gov"`, `"tenant":""`, 1),
		"a delivered key without its fingerprint": strings.Replace(string(good), `"commitment_key":"derived"`, `"commitment_key":"delivered"`, 1),
		"trailing data": string(good) + `{}`,
	} {
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, savedFile), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := loadSaved(dir); err == nil {
			t.Errorf("a kept configuration with %s was read", what)
		}
	}
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, savedFile), good, 0o600); err != nil {
		t.Fatal(err)
	}
	if s, err := loadSaved(dir); err != nil || s.PackRef != "car-register" {
		t.Errorf("a good kept configuration: %+v %v", s, err)
	}
	if s, err := loadSaved(t.TempDir()); err != nil || s != nil {
		t.Errorf("no kept configuration: %+v %v", s, err)
	}
}

func TestARunningRegisterKeepsAChangeForTheNextRestart(t *testing.T) {
	dir := t.TempDir()
	app := registerApp(t, dir, nil)
	if status, out := configureOver(t, app, configurationBody(t, nil)); status != http.StatusOK {
		t.Fatalf("configure: %d %v", status, out)
	}
	before, _ := os.ReadFile(filepath.Join(dir, savedFile))

	for what, body := range map[string]string{
		"another tenant":          `{"tenant":"other"}`,
		"a pack that is not here": `{"pack_ref":"no-such-pack"}`,
		"a bad interval":          `{"checkpoint_interval":"soon"}`,
		"another commitment key":  `{"commitment_key":"` + strings.Repeat("ef", 32) + `"}`,
	} {
		if status, _ := configureOver(t, app, body); status == http.StatusOK {
			t.Errorf("%s was accepted", what)
		}
	}
	if after, _ := os.ReadFile(filepath.Join(dir, savedFile)); string(after) != string(before) {
		t.Error("a refused change was kept")
	}

	status, out := configureOver(t, app, `{"checkpoint_interval":"3h"}`)
	if status != http.StatusOK || out["status"] != "already_configured" || !strings.Contains(out["configuration"].(string), "next restart") {
		t.Fatalf("a new interval: %d %v", status, out)
	}
	if s, _ := loadSaved(dir); s.CheckpointInterval != "3h" || s.Tenant != "gov" || len(s.Pack) == 0 {
		t.Errorf("kept %+v", s)
	}
	if _, out := configureOver(t, app, `{"checkpoint_interval":"3h","tenant":"gov"}`); out["configuration"] != "unchanged" {
		t.Errorf("the same again: %v", out)
	}
	// A call about other things leaves the kept configuration alone.
	if _, out := configureOver(t, app, `{"admins":""}`); out["configuration"] != nil {
		t.Errorf("a call about nothing kept: %v", out)
	}
}
