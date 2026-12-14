// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE.

// Package config reads the register's runtime configuration from the
// environment the platform injects.
package config

import (
	"errors"
	"os"
	"strconv"
	"strings"
	"time"
)

// Config is the process-level configuration. Everything a deployer
// chooses per register (tenant, commitment key, schema pack, retention,
// customer key) arrives later through the attested configure call, not
// from here.
type Config struct {
	// Port is the host-network port the platform assigned. Required:
	// there is no fallback, because a hard-coded port collides with
	// co-located apps and fails the readiness probe.
	Port int

	// DataDir is the per-app sealed volume. Its LUKS key is released to
	// the measured build at boot, so everything under it is encrypted at
	// rest under a key the host never sees.
	DataDir string

	// Name identifies this instance in checkpoints and log lines.
	Name string

	// ImageDigest is the workload measurement the platform injects. It
	// is stamped into every checkpoint so a reader knows which build
	// signed it.
	ImageDigest string

	// ManagerURL, ContainerName and ContainerToken are the in-enclave
	// SDK callback credentials. They are runtime secrets and are not
	// part of the attested spec.
	ManagerURL     string
	ContainerName  string
	ContainerToken string
	AppID          string

	// OIDC issuer and audience for end-user bearer tokens.
	Issuer   string
	Audience string

	// DevAuth accepts "dev:<sub>:<role>[,<role>…]" bearer tokens instead
	// of verifying against the identity provider. Local development and
	// tests only; refused when the platform callback credentials are
	// present.
	DevAuth bool

	// Mode is "active" or "standby".
	Mode string

	// PrimaryURL is the active register a standby follows.
	PrimaryURL string

	// SelfConfigure boots straight into a working register instead of
	// waiting for the configure call. Development, and the standby
	// role, which is configured from its primary rather than by a
	// deployer.
	SelfConfigure bool

	// CommitmentKeyHex, when set, supplies the ledger commitment key
	// from the environment rather than through the configure call.
	CommitmentKeyHex string

	// Sources names the external sources of a self-configured register,
	// as a configure call would: development and tests, where a mock
	// stands in for each.
	Sources string

	// Tenant is the default tenant for a self-configured register.
	Tenant string

	// PackPath is a schema pack baked into the image, loaded when the
	// register self-configures.
	PackPath string

	// CheckpointInterval is how often a root checkpoint is issued on a
	// quiet register; significant events issue one regardless.
	CheckpointInterval time.Duration

	// StandbyInterval is how often a standby pulls from its primary.
	StandbyInterval time.Duration

	// WebDir is where the built browser UI lives in the image.
	WebDir string

	// SiteDir is where an adopter site lives, when the image carries
	// one: public pages, single-page shells and static files served in
	// front of the register, with the console moved to /console.
	SiteDir string

	// ClientID is the client the console signs people in as at the
	// identity provider. It decides which subject the register sees for
	// a person, and nothing else: a wrong value signs in strangers, it
	// does not let anyone in.
	ClientID string

	// SignInProviders narrows the federated identities the console offers
	// on a direct adopter name, in order (github, google, microsoft,
	// linkedin). Empty offers every provider the identity provider has.
	SignInProviders []string

	// Insights keeps counts of how the signed-in pages are used, and tells
	// the pages to send them (internal/insights). Off unless "on".
	Insights bool
}

// Modes.
const (
	ModeActive  = "active"
	ModeStandby = "standby"
)

// Load reads the environment.
func Load() (*Config, error) {
	c := &Config{
		DataDir:            env("REGISTER_DATA_DIR", "/data"),
		Name:               env("REGISTER_NAME", env("PRIVASYS_CONTAINER_NAME", "register")),
		ImageDigest:        os.Getenv("PRIVASYS_IMAGE_DIGEST"),
		ManagerURL:         os.Getenv("PRIVASYS_MANAGER_URL"),
		ContainerName:      os.Getenv("PRIVASYS_CONTAINER_NAME"),
		ContainerToken:     os.Getenv("PRIVASYS_CONTAINER_TOKEN"),
		AppID:              os.Getenv("PRIVASYS_APP_ID"),
		Issuer:             env("REGISTER_OIDC_ISSUER", "https://privasys.id"),
		Audience:           os.Getenv("REGISTER_OIDC_AUDIENCE"),
		Mode:               env("REGISTER_MODE", ModeActive),
		PrimaryURL:         os.Getenv("REGISTER_PRIMARY_URL"),
		CommitmentKeyHex:   os.Getenv("REGISTER_COMMITMENT_KEY"),
		Tenant:             env("REGISTER_TENANT", "default"),
		Sources:            os.Getenv("REGISTER_SOURCES"),
		WebDir:             env("REGISTER_WEB_DIR", "/web"),
		SignInProviders:    list(os.Getenv("REGISTER_SIGNIN_PROVIDERS")),
		Insights:           os.Getenv("REGISTER_INSIGHTS") == "on",
		SiteDir:            os.Getenv("REGISTER_SITE_DIR"),
		ClientID:           os.Getenv("REGISTER_CLIENT_ID"),
		PackPath:           os.Getenv("REGISTER_PACK"),
		CheckpointInterval: duration("REGISTER_CHECKPOINT_INTERVAL", 24*time.Hour),
		StandbyInterval:    duration("REGISTER_STANDBY_INTERVAL", 30*time.Second),
	}

	// An image that carries a site at the conventional place serves it
	// without being told to.
	if c.SiteDir == "" {
		if fi, err := os.Stat("/site"); err == nil && fi.IsDir() {
			c.SiteDir = "/site"
		}
	}

	port := os.Getenv("PORT")
	if port == "" {
		return nil, errors.New("config: PORT is required (the platform assigns it per app)")
	}
	n, err := strconv.Atoi(port)
	if err != nil || n <= 0 || n > 65535 {
		return nil, errors.New("config: PORT is not a valid port number")
	}
	c.Port = n

	c.DevAuth = truthy(os.Getenv("REGISTER_DEV_AUTH"))
	if c.DevAuth && c.ContainerToken != "" {
		return nil, errors.New("config: REGISTER_DEV_AUTH must not be set on the platform")
	}
	c.SelfConfigure = truthy(os.Getenv("REGISTER_SELF_CONFIGURE")) || c.Mode == ModeStandby

	// Bearer tokens are for this app and no other. On the platform the app
	// is its own audience, the one the page asks for; anywhere else it must
	// be named. Only development, which verifies nothing, goes without.
	if c.Audience == "" && c.OnPlatform() {
		if id := AppIDHex(c.AppID); id != "" {
			c.Audience = "app:" + id
		}
	}
	if c.Audience == "" && !c.DevAuth {
		return nil, errors.New("config: no audience for bearer tokens: set REGISTER_OIDC_AUDIENCE, or run on the platform with PRIVASYS_APP_ID")
	}

	switch c.Mode {
	case ModeActive:
	case ModeStandby:
		if c.PrimaryURL == "" {
			return nil, errors.New("config: REGISTER_MODE=standby needs REGISTER_PRIMARY_URL")
		}
	default:
		return nil, errors.New("config: REGISTER_MODE must be active or standby")
	}
	return c, nil
}

// OnPlatform reports whether the enclave manager callback credentials
// are present, i.e. the register is running as a platform container
// rather than on a developer's machine.
func (c *Config) OnPlatform() bool {
	return c.ContainerName != "" && c.ContainerToken != "" && c.ManagerURL != ""
}

func env(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}

func truthy(v string) bool {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "1", "true", "yes", "on":
		return true
	}
	return false
}

func duration(key string, fallback time.Duration) time.Duration {
	v := os.Getenv(key)
	if v == "" {
		return fallback
	}
	d, err := time.ParseDuration(v)
	if err != nil || d <= 0 {
		return fallback
	}
	return d
}

// list splits a comma-separated setting, trimming blanks.
func list(v string) []string {
	var out []string
	for _, p := range strings.Split(v, ",") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

// AppIDHex is the app id as the attestation certificate and the identity
// provider write it: lower-case hex, no dashes. Anything that is not a
// 32-digit hex string once the dashes are removed yields "".
func AppIDHex(raw string) string {
	id := strings.ToLower(strings.ReplaceAll(strings.TrimSpace(raw), "-", ""))
	if len(id) != 32 {
		return ""
	}
	for _, c := range id {
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return ""
		}
	}
	return id
}

// AppIDUUID is the app id in the dashed UUID form the control plane holds
// it in, as identity-provider audiences name it; empty when malformed.
func AppIDUUID(raw string) string {
	h := AppIDHex(raw)
	if h == "" {
		return ""
	}
	return h[0:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:32]
}
