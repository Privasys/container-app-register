// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE.

package store

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

// Layout is the version of the table layout this build writes. A data
// directory written by another layout is refused rather than read
// wrongly: the SQL layer cannot alter a column in place, so widening
// the payload columns from BLOB to MEDIUMBLOB (layout 2) made a fresh
// directory, or a restore from an export, the only way across.
const Layout = "2"

// layoutFile marks a data directory with the layout that wrote it.
const layoutFile = "layout"

// The register's base tables. Every one of them is ordinary ledger
// state: the root commits to the transaction log, the object heads, the
// record versions, the schemas, the policies and the keys alike.
//
// Constraints the SQL layer imposes, and how the register lives with
// them: every table declares a primary key; there are no foreign keys,
// so referential rules are enforced in the core (see the register
// package); there are no column defaults, so every INSERT names every
// column; and there is no DECIMAL, JSON or ENUM, so payloads travel as
// canonical JSON in MEDIUMBLOB columns (a BLOB holds 64 KiB, and a
// class schema generated from a large field scheme runs to several
// hundred) and timestamps as Unix seconds.
var baseTables = []tableDDL{
	{
		name: "transactions",
		ddl: `CREATE TABLE ` + "`transactions`" + ` (
			seq BIGINT UNSIGNED PRIMARY KEY AUTO_INCREMENT,
			txid CHAR(64) NOT NULL,
			tenant VARCHAR(64) NOT NULL,
			kind VARCHAR(48) NOT NULL,
			class VARCHAR(64) NOT NULL,
			object_id VARCHAR(96) NOT NULL,
			author_sub VARCHAR(160) NOT NULL,
			author_display VARCHAR(160) NOT NULL,
			author_role VARCHAR(64) NOT NULL,
			summary VARCHAR(255) NOT NULL,
			created_at BIGINT NOT NULL,
			state VARCHAR(16) NOT NULL,
			root_before CHAR(64) NOT NULL,
			version_before BIGINT UNSIGNED NOT NULL,
			version_after BIGINT UNSIGNED NOT NULL,
			envelope MEDIUMBLOB NOT NULL,
			write_set MEDIUMBLOB NOT NULL
		)`,
		indexes: []string{
			"CREATE UNIQUE INDEX `tx_txid` ON `transactions` (txid)",
			"CREATE INDEX `tx_tenant_time` ON `transactions` (tenant, created_at)",
			"CREATE INDEX `tx_object` ON `transactions` (object_id, seq)",
			"CREATE INDEX `tx_state` ON `transactions` (state)",
			"CREATE INDEX `tx_author` ON `transactions` (author_sub)",
			"CREATE INDEX `tx_kind` ON `transactions` (kind)",
		},
	},
	{
		name: "tx_refs",
		ddl: `CREATE TABLE ` + "`tx_refs`" + ` (
			txid CHAR(64) NOT NULL,
			idx INT UNSIGNED NOT NULL,
			ref_type VARCHAR(24) NOT NULL,
			target VARCHAR(160) NOT NULL,
			PRIMARY KEY (txid, idx)
		)`,
		indexes: []string{
			"CREATE INDEX `ref_target` ON `tx_refs` (target)",
			"CREATE INDEX `ref_type` ON `tx_refs` (ref_type)",
		},
	},
	{
		name: "objects",
		ddl: `CREATE TABLE ` + "`objects`" + ` (
			id VARCHAR(96) PRIMARY KEY,
			tenant VARCHAR(64) NOT NULL,
			class VARCHAR(64) NOT NULL,
			natural_key VARCHAR(191) NOT NULL,
			head_version BIGINT UNSIGNED NOT NULL,
			status VARCHAR(32) NOT NULL,
			created_at BIGINT NOT NULL,
			updated_at BIGINT NOT NULL,
			created_tx CHAR(64) NOT NULL,
			updated_tx CHAR(64) NOT NULL,
			erased BOOLEAN NOT NULL
		)`,
		indexes: []string{
			"CREATE UNIQUE INDEX `obj_natural_key` ON `objects` (tenant, class, natural_key)",
			"CREATE INDEX `obj_class` ON `objects` (tenant, class, status)",
			"CREATE INDEX `obj_updated` ON `objects` (updated_at)",
			// A page of a class in the order it changed, without sorting the class:
			// the listing orders by these columns, which the index serves as they are.
			"CREATE INDEX `obj_class_updated` ON `objects` (tenant, class, updated_at)",
			"CREATE INDEX `obj_class_status_updated` ON `objects` (tenant, class, status, updated_at)",
		},
	},
	{
		// The natural-key index is what makes "this was never registered
		// here" provable. An absence proof is about one ledger key, so
		// the key a citizen actually asks about (a VIN, a plate) has to
		// be a key in its own right, not a column inside a row keyed by
		// something else.
		name: "natural_keys",
		ddl: `CREATE TABLE ` + "`natural_keys`" + ` (
			tenant VARCHAR(64) NOT NULL,
			class VARCHAR(64) NOT NULL,
			natural_key VARCHAR(191) NOT NULL,
			object_id VARCHAR(96) NOT NULL,
			updated_at BIGINT NOT NULL,
			PRIMARY KEY (tenant, class, natural_key)
		)`,
		indexes: []string{
			"CREATE INDEX `natkey_object` ON `natural_keys` (object_id)",
		},
	},
	{
		name: "record_versions",
		ddl: `CREATE TABLE ` + "`record_versions`" + ` (
			object_id VARCHAR(96) NOT NULL,
			version BIGINT UNSIGNED NOT NULL,
			txid CHAR(64) NOT NULL,
			schema_id VARCHAR(128) NOT NULL,
			created_at BIGINT NOT NULL,
			status VARCHAR(32) NOT NULL,
			payload_hash VARCHAR(96) NOT NULL,
			payload MEDIUMBLOB NOT NULL,
			enc_scope VARCHAR(191) NOT NULL,
			pruned BOOLEAN NOT NULL,
			prune_policy VARCHAR(64) NOT NULL,
			PRIMARY KEY (object_id, version)
		)`,
		indexes: []string{
			"CREATE INDEX `rec_txid` ON `record_versions` (txid)",
			"CREATE INDEX `rec_scope` ON `record_versions` (enc_scope)",
			"CREATE INDEX `rec_pruned` ON `record_versions` (pruned)",
		},
	},
	{
		name: "schemas",
		ddl: `CREATE TABLE ` + "`schemas`" + ` (
			id VARCHAR(128) PRIMARY KEY,
			class VARCHAR(64) NOT NULL,
			version INT UNSIGNED NOT NULL,
			active BOOLEAN NOT NULL,
			doc MEDIUMBLOB NOT NULL,
			created_at BIGINT NOT NULL,
			txid CHAR(64) NOT NULL
		)`,
		indexes: []string{
			"CREATE INDEX `schema_class` ON `schemas` (class, version)",
		},
	},
	{
		name: "policies",
		ddl: `CREATE TABLE ` + "`policies`" + ` (
			id VARCHAR(64) PRIMARY KEY,
			kind VARCHAR(32) NOT NULL,
			tenant VARCHAR(64) NOT NULL,
			class VARCHAR(64) NOT NULL,
			version INT UNSIGNED NOT NULL,
			active BOOLEAN NOT NULL,
			doc MEDIUMBLOB NOT NULL,
			created_at BIGINT NOT NULL,
			txid CHAR(64) NOT NULL
		)`,
		indexes: []string{
			"CREATE INDEX `policy_scope` ON `policies` (tenant, class, kind)",
		},
	},
	{
		name: "tasks",
		ddl: `CREATE TABLE ` + "`tasks`" + ` (
			id VARCHAR(96) PRIMARY KEY,
			tenant VARCHAR(64) NOT NULL,
			workflow VARCHAR(64) NOT NULL,
			class VARCHAR(64) NOT NULL,
			object_id VARCHAR(96) NOT NULL,
			state VARCHAR(24) NOT NULL,
			proposer_sub VARCHAR(160) NOT NULL,
			proposer_role VARCHAR(64) NOT NULL,
			counterparty VARCHAR(160) NOT NULL,
			counterparty_state VARCHAR(24) NOT NULL,
			payload MEDIUMBLOB NOT NULL,
			evidence MEDIUMBLOB NOT NULL,
			message VARCHAR(255) NOT NULL,
			created_at BIGINT NOT NULL,
			updated_at BIGINT NOT NULL,
			decided_by VARCHAR(160) NOT NULL,
			decided_at BIGINT NOT NULL,
			decision_reason VARCHAR(255) NOT NULL,
			txid CHAR(64) NOT NULL
		)`,
		indexes: []string{
			"CREATE INDEX `task_state` ON `tasks` (tenant, state, updated_at)",
			"CREATE INDEX `task_object` ON `tasks` (object_id)",
			"CREATE INDEX `task_counterparty` ON `tasks` (counterparty, state)",
			// A proposer's own proposals, and everyone's, newest first, read in
			// index order: the listing never sorts the whole table.
			"CREATE INDEX `task_proposer` ON `tasks` (tenant, proposer_sub, updated_at)",
			"CREATE INDEX `task_proposer_state` ON `tasks` (tenant, proposer_sub, state, updated_at)",
			"CREATE INDEX `task_time` ON `tasks` (tenant, updated_at)",
			// The proposals of one workflow, for the roles that decide it.
			"CREATE INDEX `task_workflow` ON `tasks` (tenant, workflow, updated_at)",
			"CREATE INDEX `task_workflow_state` ON `tasks` (tenant, workflow, state, updated_at)",
		},
	},
	{
		name: "keks",
		ddl: `CREATE TABLE ` + "`keks`" + ` (
			id VARCHAR(96) PRIMARY KEY,
			tenant VARCHAR(64) NOT NULL,
			algo VARCHAR(24) NOT NULL,
			public_key VARBINARY(1024) NOT NULL,
			enrolled_at BIGINT NOT NULL,
			active BOOLEAN NOT NULL,
			txid CHAR(64) NOT NULL
		)`,
		indexes: []string{
			"CREATE INDEX `kek_tenant` ON `keks` (tenant, active)",
		},
	},
	{
		name: "dek_keys",
		ddl: `CREATE TABLE ` + "`dek_keys`" + ` (
			scope VARCHAR(191) PRIMARY KEY,
			tenant VARCHAR(64) NOT NULL,
			kind VARCHAR(32) NOT NULL,
			subject VARCHAR(96) NOT NULL,
			op_wrap VARBINARY(512) NOT NULL,
			rec_wrap VARBINARY(2048) NOT NULL,
			kek_id VARCHAR(96) NOT NULL,
			created_at BIGINT NOT NULL,
			destroyed_at BIGINT NOT NULL,
			txid CHAR(64) NOT NULL
		)`,
		indexes: []string{
			"CREATE INDEX `dek_subject` ON `dek_keys` (tenant, subject)",
			"CREATE INDEX `dek_destroyed` ON `dek_keys` (destroyed_at)",
		},
	},
	{
		name: "prune_marks",
		ddl: `CREATE TABLE ` + "`prune_marks`" + ` (
			txid CHAR(64) NOT NULL,
			idx INT UNSIGNED NOT NULL,
			object_id VARCHAR(96) NOT NULL,
			from_version BIGINT UNSIGNED NOT NULL,
			to_version BIGINT UNSIGNED NOT NULL,
			policy_id VARCHAR(64) NOT NULL,
			reason VARCHAR(64) NOT NULL,
			created_at BIGINT NOT NULL,
			PRIMARY KEY (txid, idx)
		)`,
		indexes: []string{
			"CREATE INDEX `prune_object` ON `prune_marks` (object_id, from_version)",
		},
	},
	{
		name: "webhooks",
		ddl: `CREATE TABLE ` + "`webhooks`" + ` (
			id VARCHAR(64) PRIMARY KEY,
			tenant VARCHAR(64) NOT NULL,
			url VARCHAR(255) NOT NULL,
			secret VARBINARY(128) NOT NULL,
			events VARCHAR(255) NOT NULL,
			txid CHAR(64) NOT NULL,
			active BOOLEAN NOT NULL,
			created_at BIGINT NOT NULL
		)`,
	},
	{
		// Who holds which role in this register. A person signed in over a
		// sealed session is known by a subject only this register sees, so
		// their roles cannot come from the identity provider: they are
		// granted here, by a transaction that says who granted them and why.
		name: "members",
		ddl: `CREATE TABLE ` + "`members`" + ` (
			id VARCHAR(400) PRIMARY KEY,
			tenant VARCHAR(64) NOT NULL,
			sub VARCHAR(256) NOT NULL,
			role VARCHAR(64) NOT NULL,
			display VARCHAR(128) NOT NULL,
			granted_by VARCHAR(256) NOT NULL,
			granted_at BIGINT NOT NULL,
			txid CHAR(64) NOT NULL
		)`,
		indexes: []string{
			"CREATE INDEX `member_sub` ON `members` (tenant, sub)",
		},
	},
	{
		// What the identity provider said about a person when they signed
		// in. It keeps no profile of its own, so the name and the address
		// it proved reach the register with the first request after a
		// sign-in and never again until the next one; the register keeps
		// them here, keyed by the subject, sealed under a key of the
		// person's own (scope), to know the person afterwards.
		name: "profiles",
		ddl: `CREATE TABLE ` + "`profiles`" + ` (
			sub VARCHAR(256) PRIMARY KEY,
			scope VARCHAR(191) NOT NULL,
			sealed VARBINARY(2048) NOT NULL,
			first_seen BIGINT NOT NULL,
			updated_at BIGINT NOT NULL
		)`,
	},
	{
		// The organisation an invitation brings its person into, and
		// whether they will administer it there.
		name: "invite_organisations",
		ddl: `CREATE TABLE ` + "`invite_organisations`" + ` (
			id VARCHAR(32) PRIMARY KEY,
			organisation VARCHAR(191) NOT NULL,
			admin BOOLEAN NOT NULL
		)`,
	},
	{
		// The role an invitation into an organisation was issued under,
		// when its inviter manages only some roles.
		name: "invite_narrowed",
		ddl: `CREATE TABLE ` + "`invite_narrowed`" + ` (
			id VARCHAR(32) PRIMARY KEY,
			role VARCHAR(64) NOT NULL
		)`,
	},
	{
		// When, by whom and why an invitation was withdrawn. The reason is
		// free text in a permanent ledger, so it is short and optional, and
		// the page that asks for it asks for no personal data.
		name: "invite_revocations",
		ddl: `CREATE TABLE ` + "`invite_revocations`" + ` (
			id VARCHAR(32) PRIMARY KEY,
			revoked_at BIGINT NOT NULL,
			revoked_by VARCHAR(256) NOT NULL,
			reason VARCHAR(1024) NOT NULL,
			txid CHAR(64) NOT NULL
		)`,
	},
	{
		// Which invitation renewed another: keyed by the invitation renewed,
		// so each is renewed once.
		name: "invite_renewals",
		ddl: `CREATE TABLE ` + "`invite_renewals`" + ` (
			id VARCHAR(32) PRIMARY KEY,
			renewed_by VARCHAR(32) NOT NULL,
			txid CHAR(64) NOT NULL
		)`,
		indexes: []string{
			"CREATE INDEX `invite_renewals_renewed_by` ON `invite_renewals` (renewed_by)",
		},
	},
	{
		// The appointment record an invitation binds its person to.
		name: "invite_appointments",
		ddl: `CREATE TABLE ` + "`invite_appointments`" + ` (
			id VARCHAR(32) PRIMARY KEY,
			class VARCHAR(64) NOT NULL,
			natural_key VARCHAR(191) NOT NULL
		)`,
	},
	{
		// Who holds each appointment: one person per appointment record.
		// The role is held while the record is current; the row stays
		// when the record ends, and gives nothing from then on.
		name: "appointment_holders",
		ddl: `CREATE TABLE ` + "`appointment_holders`" + ` (
			tenant VARCHAR(64) NOT NULL,
			class VARCHAR(64) NOT NULL,
			natural_key VARCHAR(191) NOT NULL,
			sub VARCHAR(256) NOT NULL,
			role VARCHAR(64) NOT NULL,
			granted_by VARCHAR(256) NOT NULL,
			since BIGINT NOT NULL,
			txid CHAR(64) NOT NULL,
			PRIMARY KEY (tenant, class, natural_key)
		)`,
		indexes: []string{
			"CREATE INDEX `appointment_holders_sub` ON `appointment_holders` (tenant, sub)",
		},
	},
	{
		// The appointment holdings a record put in place itself, by naming
		// its holder, as opposed to an accepted invitation.
		name: "appointment_named",
		ddl: `CREATE TABLE ` + "`appointment_named`" + ` (
			tenant VARCHAR(64) NOT NULL,
			class VARCHAR(64) NOT NULL,
			natural_key VARCHAR(191) NOT NULL,
			since BIGINT NOT NULL,
			PRIMARY KEY (tenant, class, natural_key)
		)`,
	},
	{
		// The wallets each member approves their acts on, one row each,
		// like devices: a member may bind several, and any of them
		// approves. A wallet serves one member.
		name: "member_wallets",
		ddl: `CREATE TABLE ` + "`member_wallets`" + ` (
			tenant VARCHAR(64) NOT NULL,
			sub VARCHAR(256) NOT NULL,
			wallet VARCHAR(256) NOT NULL,
			label VARCHAR(64) NOT NULL,
			bound_at BIGINT NOT NULL,
			last_used_at BIGINT NOT NULL,
			txid CHAR(64) NOT NULL,
			PRIMARY KEY (tenant, sub, wallet)
		)`,
		indexes: []string{
			"CREATE INDEX `member_wallets_wallet` ON `member_wallets` (tenant, wallet)",
		},
	},
	{
		// The operation approvals spent, one row each, written with the
		// act they approved: an approval is never spent twice.
		name: "step_up_approvals",
		ddl: `CREATE TABLE ` + "`step_up_approvals`" + ` (
			id VARCHAR(191) PRIMARY KEY,
			tenant VARCHAR(64) NOT NULL,
			sub VARCHAR(256) NOT NULL,
			wallet VARCHAR(256) NOT NULL,
			op_hash VARCHAR(64) NOT NULL,
			approved_at BIGINT NOT NULL,
			txid CHAR(64) NOT NULL
		)`,
	},
	{
		// The roles an organisation holds, which its members inherit.
		name: "organisation_roles",
		ddl: `CREATE TABLE ` + "`organisation_roles`" + ` (
			tenant VARCHAR(64) NOT NULL,
			organisation VARCHAR(191) NOT NULL,
			role VARCHAR(64) NOT NULL,
			since BIGINT NOT NULL,
			txid CHAR(64) NOT NULL,
			PRIMARY KEY (tenant, organisation, role)
		)`,
	},
	{
		// Who belongs to which organisation, and who administers it.
		name: "affiliations",
		ddl: `CREATE TABLE ` + "`affiliations`" + ` (
			tenant VARCHAR(64) NOT NULL,
			sub VARCHAR(256) NOT NULL,
			organisation VARCHAR(191) NOT NULL,
			admin BOOLEAN NOT NULL,
			since BIGINT NOT NULL,
			txid CHAR(64) NOT NULL,
			PRIMARY KEY (tenant, sub, organisation)
		)`,
		indexes: []string{
			"CREATE INDEX `affiliations_organisation` ON `affiliations` (tenant, organisation)",
		},
	},
	{
		// The access level a person holds in their organisation, when one
		// narrows what its roles give them. No row, no level.
		name: "affiliation_levels",
		ddl: `CREATE TABLE ` + "`affiliation_levels`" + ` (
			tenant VARCHAR(64) NOT NULL,
			sub VARCHAR(256) NOT NULL,
			organisation VARCHAR(191) NOT NULL,
			level VARCHAR(64) NOT NULL,
			since BIGINT NOT NULL,
			txid CHAR(64) NOT NULL,
			PRIMARY KEY (tenant, sub, organisation)
		)`,
	},
	{
		// The access level an invitation into an organisation gives.
		name: "invite_levels",
		ddl: `CREATE TABLE ` + "`invite_levels`" + ` (
			id VARCHAR(32) PRIMARY KEY,
			level VARCHAR(64) NOT NULL
		)`,
	},
	{
		// Who an emailed invitation is for, sealed under a key of the
		// invitation's own, which goes when the invitation is finished.
		name: "invite_recipients",
		ddl: `CREATE TABLE ` + "`invite_recipients`" + ` (
			id VARCHAR(32) PRIMARY KEY,
			tenant VARCHAR(64) NOT NULL,
			scope VARCHAR(191) NOT NULL,
			sealed VARBINARY(4096) NOT NULL,
			reminded_at BIGINT NOT NULL
		)`,
	},
	{
		// Invitations: a single-use link that grants one role to whoever
		// opens it and signs in. Only the hash of the link's secret is
		// kept, so the log can show an invitation without being one.
		name: "invites",
		ddl: `CREATE TABLE ` + "`invites`" + ` (
			id VARCHAR(32) PRIMARY KEY,
			tenant VARCHAR(64) NOT NULL,
			role VARCHAR(64) NOT NULL,
			label VARCHAR(128) NOT NULL,
			secret_hash VARBINARY(32) NOT NULL,
			created_by VARCHAR(256) NOT NULL,
			created_at BIGINT NOT NULL,
			expires_at BIGINT NOT NULL,
			used_by VARCHAR(256) NOT NULL,
			used_at BIGINT NOT NULL,
			revoked BOOLEAN NOT NULL,
			txid CHAR(64) NOT NULL
		)`,
	},
	{
		name: "registry",
		ddl: `CREATE TABLE ` + "`registry`" + ` (
			k VARCHAR(96) PRIMARY KEY,
			v VARBINARY(4096) NOT NULL,
			updated_at BIGINT NOT NULL
		)`,
	},
}

type tableDDL struct {
	name    string
	ddl     string
	indexes []string
}

// Migrate creates any base table that does not exist yet. Creating a
// table is itself a ledger commit, so a fresh register's first
// transactions are the ones that bring its own catalogue into being.
func (s *Store) Migrate() error {
	if err := s.checkLayout(); err != nil {
		return err
	}
	return s.Do(func(tx *Tx) error {
		existing, err := tx.Tables()
		if err != nil {
			return err
		}
		for _, t := range baseTables {
			if existing[t.name] {
				// A table from an earlier build gains the indexes added
				// since; building one reads the table once, at start.
				if err := tx.AddMissingIndexes(t.name, t.indexes); err != nil {
					return err
				}
				continue
			}
			if err := tx.Exec(t.ddl); err != nil {
				return fmt.Errorf("store: create %s: %w", t.name, err)
			}
			for _, idx := range t.indexes {
				if err := tx.Exec(idx); err != nil {
					return fmt.Errorf("store: index on %s: %w", t.name, err)
				}
			}
		}
		// A directory from before profiles were sealed held names and
		// addresses in the clear, in this table and on membership rows.
		// They are removed rather than converted: the next sign-in records
		// the person again, sealed. Only development data ever had this form.
		if existing["identities"] {
			if err := tx.Exec("DROP TABLE `identities`"); err != nil {
				return fmt.Errorf("store: remove identities: %w", err)
			}
			if existing["members"] {
				if err := tx.Exec("UPDATE `members` SET display = ''"); err != nil {
					return fmt.Errorf("store: clear member names: %w", err)
				}
			}
		}
		return nil
	})
}

// checkLayout refuses a data directory written by another table layout
// and marks a fresh one with the layout of this build.
func (s *Store) checkLayout() error {
	marker := filepath.Join(s.dir, layoutFile)
	got, err := os.ReadFile(marker)
	switch {
	case err == nil:
		if v := string(bytes.TrimSpace(got)); v != Layout {
			return fmt.Errorf("store: data directory %s holds table layout %s and this build writes layout %s; point REGISTER_DATA_DIR at a fresh directory or restore from an export", s.dir, v, Layout)
		}
		return nil
	case !os.IsNotExist(err):
		return fmt.Errorf("store: layout marker: %w", err)
	}
	// No marker. Tables already present were written by layout 1, which
	// predates the marker; an empty catalogue is a fresh directory.
	var populated bool
	if err := s.Do(func(tx *Tx) error {
		tables, err := tx.Tables()
		populated = tables["transactions"]
		return err
	}); err != nil {
		return err
	}
	if populated {
		return fmt.Errorf("store: data directory %s holds table layout 1 (BLOB payload columns) and this build writes layout %s; point REGISTER_DATA_DIR at a fresh directory or restore from an export", s.dir, Layout)
	}
	return os.WriteFile(marker, []byte(Layout+"\n"), 0o600)
}

var indexName = regexp.MustCompile("(?i)^CREATE (?:UNIQUE )?INDEX `([^`]+)`")

// AddMissingIndexes creates each declared index the table lacks.
func (t *Tx) AddMissingIndexes(table string, declared []string) error {
	rows, err := t.Query("SHOW INDEXES FROM " + Ident(table))
	if err != nil {
		return err
	}
	have := map[string]bool{}
	for _, row := range rows {
		have[strings.ToLower(row.Str("key_name"))] = true
	}
	for _, ddl := range declared {
		m := indexName.FindStringSubmatch(ddl)
		if m == nil || have[strings.ToLower(m[1])] {
			continue
		}
		if err := t.Exec(ddl); err != nil {
			return fmt.Errorf("store: index %s on %s: %w", m[1], table, err)
		}
	}
	return nil
}
