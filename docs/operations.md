# Operating a register

## Deploying

The image is deployed like any other Privasys container app, pinned by
digest. The platform's configure-then-freeze gate holds every path
except the health probe and `/configure` at HTTP 503 until the deployer
configures it, and re-arms on every restart.

```bash
privasys apps deploy <app> --image ghcr.io/privasys/container-app-register@sha256:…
```

Then configure it. Only an owner or admin of the app can: the gate
authorises the caller before it lets the call through.

```json
{
  "tenant": "gov",
  "pack_ref": "car-register",
  "commitment_key": "<64 hex characters, optional>",
  "checkpoint_interval": "24h",
  "customer_kek": { "id": "ministry-2026", "algo": "x25519", "public_key": "<base64>" },
  "admin_invite": true
}
```

### The first administrator

People sign in with their wallet, and the subject the register sees for
a person is its own, so the deployer cannot name the first
administrator in advance. `"admin_invite": true` makes the configure
call answer with a link:

```json
{ "status": "configured", "admin_role": "operator", "admin_invite": "/#/join/<id>/<secret>" }
```

Open it on the register's own address, sign in, and accept. The link
works once and for 24 hours. It is minted only while nobody administers
the register, so the field can stay in the stored configuration across
restarts without issuing a new link each time.

A later configure call on a running register changes nothing about the
pack, the tenant or the key. It can still name administrators, with
`admins` (comma-separated subjects, as the register shows them on the
page of a signed-in person who holds no role yet) or another
`admin_invite` if every administrator has been removed.

#### The administrators' organisation

In a pack with organisations, the administrators can belong to one from
the start, so the role is held by the organisation and they can invite
and manage their colleagues there. `admin_organisation` is a record of
the pack's organisation class; the register records it if it is not
recorded yet, the first administrator's invitation makes the person its
administrator, and each subject in `admins` joins it as an
administrator too, including one who was named before the organisation
was:

```json
{
  "admin_invite": true,
  "admin_role": "operator",
  "admin_organisation": { "reference": "OPS-1", "kind": "company", "country": "FR", "name": "Vehicle register operations" }
}
```

The answer names the organisation (`admin_organisation`) and whether
this call recorded it (`admin_organisation_recorded`). A person who
already belongs to another organisation is not moved: a person belongs
to one organisation only. The administrator role must be one an
organisation may hold (`held`: `organisation` or `either`).

A pack can also be delivered inline as `pack`, which is how a register
for a domain other than the one baked into the image is brought up
without rebuilding.

### The commitment key

Delivering it makes the key that binds the whole state something that
arrives over an attested channel and lives only in memory. The register
publishes SHA-256 of it at OID `1.3.6.1.4.1.65230.5.4.1`, so a
verifying client confirms the register was given the key it expects
without the key leaving the enclave. The cost is that the register
cannot start unattended: the key is never written down, so after a
restart it must be delivered again (see [Restarts](#restarts)).

Omitting it has the register derive one from the master secret on its
sealed volume, which starts unattended and is the right answer for a
single-custodian deployment. `/api/v1/status` reports which of the two
is in force as `commitment_key_source`, so nobody has to guess.

Either way the register writes a check value on first start and
enforces it thereafter. A restart with the wrong key says the key is
wrong; it does not open the store and report corruption.

## Restarts

The runtime re-arms its configure gate on every restart, but the
register's store is on the sealed volume, and so is its configuration.
Each accepted configure call keeps it in `configuration.json` beside the
store, written whole or not at all: the tenant, the pack (inline, or the
`pack_ref` of one baked into the image), the checkpoint interval, and
where the commitment key came from. Mail, sources, sign-in and approvals
keep their own settings beside it, as before.

At start, the register reads it:

- **Derived commitment key.** The register configures itself from the
  kept configuration, brings back the settings kept beside it, publishes
  its attested values again (the configuration fingerprint and the
  ledger root, which the runtime forgets on a restart), and only then
  tells the runtime it is configured (`config-complete`), retrying for a
  few minutes while the runtime finishes loading it. No one needs to
  send anything.
- **Delivered commitment key.** The file holds only the fact, and the
  key's fingerprint, never the key. The register stays unconfigured and
  the gate stays armed. A configure call carrying just the
  `commitment_key` brings it up with the kept tenant and pack; the wrong
  key is refused.
- **A file that cannot be read whole** stops the start: the register does
  not run on part of a configuration. A file that is read but does not
  bring the register up (a `pack_ref` the image no longer carries, say)
  leaves it unconfigured, saying why at `/health`, until the next
  configure call.

`/health` and `/api/v1/status` say where the running configuration came
from: `configuration` is `configured` (a configure call), `restored`
(the volume), or `awaiting_commitment_key`.

A configure call to a running register still works. Mail, sources,
sign-in, approvals and administrators apply at once, as before. Its
tenant and commitment key are fixed for the life of the store, and a
call naming others is refused. A new pack or checkpoint interval is
checked (a pack that does not load is refused), kept, and applies at
the next restart: the answer says `"configuration": "kept: applies at
the next restart"`. A pack named by `pack_ref` is read from the image at
each start, so a new image carries its new pack without a configure
call.

## Day one

```bash
AUTH="Authorization: Bearer $TOKEN"

# Keep the verification key. Everything later is checked against it.
curl -H "$AUTH" https://<register>/api/v1/checkpoints/key > register.key

# Enrol your own key-encryption key, before any personal data is written.
curl -H "$AUTH" -X POST https://<register>/api/v1/keys \
  -d '{"id":"ministry-2026","algo":"x25519","public_key":"<base64>"}'

# Subscribe to committed transactions and issued checkpoints.
curl -H "$AUTH" -X POST https://<register>/api/v1/webhooks \
  -d '{"id":"ministry","url":"https://…","events":["checkpoint.issued"]}'
```

Enrol the key first. A key enrolled later does not retroactively wrap
data-encryption keys that already exist, and the register says so
rather than implying otherwise.

The webhook's signing secret is returned once, at creation. Deliveries
carry `X-Register-Signature: sha256=<hmac>` over the body.

## Checkpoints

A checkpoint is `(ledger version, root)` plus a summary and a link to
the checkpoint before it, signed by a key on the sealed volume and
stamped with the measurement of the build that signed it. They are
issued at bootstrap, on the configured cadence when something has
changed, on demand, and whenever someone asks for evidence about a
state that does not have one yet.

They are only worth anything held **outside** the register. Pull them
and keep them:

```bash
curl -H "$AUTH" https://<register>/api/v1/checkpoints?limit=500 > checkpoints.json
register-verify chain checkpoints.json --key register.key
```

`chain` checks every signature, and that no version is claimed with two
different roots. That second check is what catches a fork: a register
that served two histories has to have signed both.

A quiet register issues no checkpoint. One that repeats the previous
one is not more evidence.

The chain lives beside the ledger rather than inside it, which is what
lets a checkpoint attest exactly the state that was current when it was
taken. A standby's ledger export therefore carries the primary's latest
checkpoint but not the whole chain: keep the chain where you keep your
backups, which is where it does its job anyway.

## Backup and standby

The backup unit is a ledger export rather than a volume snapshot: it is
engine-portable, restores verifiably entry by entry, and produces a
store whose root is the root it came from.

```bash
curl -H "$AUTH" "https://<register>/api/v1/export?limit=500" > page-0.json
# follow `next` until `done` is true
```

A warm standby does the same continuously:

```
REGISTER_MODE=standby
REGISTER_PRIMARY_URL=https://<primary>
REGISTER_STANDBY_TOKEN=<a token with the admin permission>
REGISTER_STANDBY_ROLE=operator
REGISTER_COMMITMENT_KEY=<the primary's key>
```

`GET /api/v1/standby` reports the position: the primary's version and
root, the standby's own, the sync duration, and whether the two roots
agree. They must, and a mismatch is reported rather than smoothed over.
Both registers need the same commitment key, or their roots are not
comparable at all.

### Restoring

Bring a register up with the same commitment key and an empty volume,
replay the export pages through the standby path, and compare the
resulting root with a checkpoint you hold. Restoring without that
comparison restores a store; restoring with it restores a store you can
show is the right one.

## Audits

See [auditing.md](auditing.md) for the auditor-facing procedure. The
operational point is that closing an audit is what physically removes
superseded and erased content, so **the audit cadence is the erasure
latency** — it belongs in the data-protection policy alongside the
backup rotation.

```bash
curl -H "$AUTH" -X POST https://<register>/api/v1/audit/close \
  -d '{"from_version":146,"from_head":"2d90…","collect":true,
       "message":"Quarterly audit"}'
```

The anchor to verify from is the checkpoint the previous audit produced;
`{"from_version":0}` audits from genesis. Verification runs before any
collection, so a failed check leaves the history intact.

`/api/v1/status` reports `history_chain`. A register created before the
chain existed shows `false` and cannot gain one — the choice is fixed
when the store is created, so the migration is a new register and a
replay of state, not an upgrade.

## Retention

```bash
# What is eligible, per policy, right now.
curl -H "$AUTH" https://<register>/api/v1/retention

# Always dry-run first.
curl -H "$AUTH" -X POST https://<register>/api/v1/retention/prune \
  -d '{"policy_id":"P02","dry_run":true}'

curl -H "$AUTH" -X POST https://<register>/api/v1/retention/prune \
  -d '{"policy_id":"P02","message":"Quarterly retention run","collect_history":true}'
```

`collect_history` also collects the ledger's own superseded versions
below the horizon, so pruned content stops being reachable through a
historical read as well as through the current state. Without it the
content is removed from the present but the ledger still holds the
older versions.

A prune never touches a live record's current version. Ending a record
is a status change: a different act, with a different name.

### Erasure

```bash
curl -H "$AUTH" -X POST https://<register>/api/v1/retention/erase \
  -d '{"object_id":"owner-…","policy_id":"P01",
       "reason":"Request received 2026-08-01; retention period expired."}'
```

Erasure destroys the subject's data-encryption key, both wraps. It
requires a policy that permits it and a class with a per-subject key —
erasing a person whose key is shared with others would erase the
others, and the register refuses rather than doing it.

Publish the figure your backup rotation implies. Live storage is
covered the moment the key is destroyed; a backup taken before the
request holds ciphertext whose key no longer exists anywhere, which is
the same practical outcome, and saying which of the two you mean is
part of being able to answer the question.

## Monitoring

`GET /api/v1/status` is the one call that answers "is this register
healthy and is its evidence current":

| Field | Watch for |
| --- | --- |
| `pending_transactions` | Should be 0. A persistent non-zero means replay is failing. |
| `last_checkpoint` | Older than the configured cadence, on a register that is committing, means checkpoint issuance is failing. |
| `ledger_version`, `root` | Should advance with activity, never go backwards. |
| `commitment_key_source` | Should be what you configured. |
| `pending_tasks` | Proposals nobody has decided. |

Logs are structured JSON on standard output, one line per request,
without bodies: a register's request bodies are the register's data.

### Usage insight

With `REGISTER_INSIGHTS=on`, a register keeps counts of how its pages are
used, for the people who run the service: which screens are opened, where people go back, cancel
or repeat an error. Its runtime configuration then carries
`insights: "register"`, and signed-in pages send labelled counts to
`POST /api/v1/insights/reports`; a role whose permissions include
`insights` reads them at `GET /api/v1/insights`. The register checks the
shape only, folds each batch into the day's counts per tenant, in
`insights/` on the sealed volume beside the ledger, and keeps nothing that
names who sent it. Counts are kept two years, never enter the ledger, and
any figure resting on fewer than five contributions is held back.

## Upgrading

An upgrade changes the measurement, so the app owner approves the new
one before the sealed volume's key is released to it. Until that
approval the new build cannot read the data — which is the guarantee
working, not a fault. The register's own key material lives on that
volume, so its checkpoint signing key survives the upgrade and the
checkpoint chain continues across it. Each checkpoint records the
measurement that signed it, so the chain shows where the build changed.

If a pack changes which properties are queryable, the first start after
the upgrade drops and rebuilds those query tables from the record
versions they derive from, and registers a new schema version. Record
data is not touched.
