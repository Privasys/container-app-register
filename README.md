# container-app-register

A schema-driven, tamper-evident register of records, running as a
confidential container on Privasys
[`enclave-os-virtual`](https://docs.privasys.org/solutions/enclave-os/).

A register is not a database with an audit table bolted on. It is a
system whose answer to "what does this record say" has to be
accompanied by "and here is why you should believe nobody changed it
behind your back". This one keeps every record version and every
governance event in
[immutable-ledger](https://github.com/Privasys/immutable-ledger), an
authenticated key-value store whose single 32-byte root attests the
whole database, and it signs that root periodically so a customer can
hold the evidence outside the register that produced it.

The generic core knows nothing about any particular domain. What a
register holds, who may do what to it, and under which procedure, is
declared in a **pack**. A national vehicle register ships as the
reference pack, and the test suite drives it end to end: first
registration with a proof-of-conformity gate, a two-party ownership
transfer that settles under policy unless a lien is open, corrections
linked to what they correct, scrappage that retires the plate, a
police stolen-vehicle flag, and a data subject's erasure that leaves
the vehicle's technical history intact and provable.

## What it gives you

**Every change carries a reason.** Every state-changing operation is a
transaction with a git-like commit envelope: author, the role they were
acting under, timestamp, a required message under git conventions, and
typed links to earlier work (`corrects:`, `supersedes:`, `approves:`,
`relates:`). The envelope and the effects are hashed together into the
transaction id, so a change and its reason are one object. A
messageless transaction is refused at the API and never reaches
storage.

**Records that come with proofs.** Rows, the catalogue and the
transaction log are all ledger entries under one sparse Merkle tree.
Any record can be returned as a signed evidence bundle: the row, an
inclusion proof, the root and version it was read at, and the signed
checkpoint anchoring exactly that state. A key that is not registered
comes back with an **absence proof** — "this vehicle was never
registered here" is a statement the register can prove, not a silence.

**Query, with evidential weight.** Listing, filtering, counting,
ordering and joining run through the ledger's own SQL layer, and every
row it serves is re-read and re-verified through the ledger rather than
served from an index. The register accepts no SQL from callers: it runs
the queries its pack declared, with typed parameters substituted as
literals.

**Deletion that is lawful and provable.** Retention pruning and
data-subject erasure are signed, policy-gated transactions. A read of a
pruned version answers "pruned per policy P02", which is a different
statement from "no such version". An erasure destroys the subject's
data-encryption key, so the plaintext is gone everywhere at once,
including in backups taken before the request, while the record, its
commitments and its history stay intact and still verify. Nothing can
be *covertly* altered or deleted; deletion itself exists, and is
explicit.

**Customer-held keys and anchors.** Personal fields are encrypted under
per-subject keys, wrapped both for the running service and for a
key-encryption key the customer enrolled and holds. Signed root
checkpoints are delivered to the customer, and
[`register-verify`](cmd/register-verify) checks them with nothing but
the files and a public key — no access to the register at all.

**An auditable lineage, not just a set of states.** Every commit extends
a hash chain over the root sequence, and the chain head is itself a leaf,
so the live root commits to the entire history behind it. Each signed
checkpoint carries that head, which makes it an audit anchor rather than
a snapshot. Given two anchors and the roots between them — all public —
an auditor folds one into the other with a pure function and no key at
all. A register that rewrote its history cannot reach the anchored head:
doing so is a preimage attack.

**Attested transport.** Caddy terminates RA-TLS in front of the
service, so a client that verified the certificate has verified a
hardware quote over the measurement of the build serving it. The
register additionally publishes SHA-256 of its commitment key at OID
`1.3.6.1.4.1.65230.5.4.1` and its live ledger root at
`1.3.6.1.4.1.65230.5.4.2`, so the same handshake that proves what code
is running also proves what key it was given and what state it serves.

## What it looks like

One transaction, in full: what changed, who changed it and under which
role, why, the roots either side, the typed links to the proposal it
approves and the record it corrects, and the effects themselves.

![A transaction in the explorer](docs/screenshots/transaction.png)

An evidence bundle, checked in the page rather than taken on trust. The
proof is recomputed from hashes, the signature is checked against a key
the reader fetched once, and the anchor is the checkpoint attesting that
exact state.

![A verified proof](docs/screenshots/proof.png)

The same bundle after one byte was altered between the register and the
page. The tree is untouched, so the proof still folds; the row no longer
matches what was signed, and the page says which check failed and why.

![A tampered proof](docs/screenshots/proof-tampered.png)

More in [`docs/screenshots/`](docs/screenshots): the log, a record's
timeline with the diff a correction produced, personal data withheld
from a role without clearance, the checkpoint chain, and the retention
report.

## How a change lands

```
propose ──▶ [counterparty accepts] ──▶ review ──▶ decide
   │                                                 │
   │                                                 ▼
   └── conditions checked here ────────────▶ conditions checked again
                                                     │
                                                     ▼
                          envelope + write set ─▶ transaction (pending)
                                                     │
                                                     ▼
                                             effects applied
                                                     │
                                                     ▼
                                            transaction (applied)
```

The envelope, the effects and the record that the action completed land
as **one atomic commit**, so an action occupies exactly one ledger
version and adds exactly one link to the lineage chain. Either the whole
action happened or none of it did; there is no half-applied state to
recover from. Conditions are evaluated at proposal and again at
decision, because the state a decision applies to is the state it is
taken in.

There is deliberately no "root after" recorded against a transaction. A
row cannot carry the root of the commit that writes it: the value would
be part of the bytes that root is computed over. What a transaction
records is where it started; the root it produced lives in the lineage
chain, at version_before + 1.

## Running it

The platform's configure-then-freeze gate divides startup. The process
binds its port and serves its health probe immediately; the enclave
manager holds every other path at HTTP 503 until the deployer posts a
configuration, and re-arms the gate on every restart.

```bash
curl -X POST https://<register>/configure \
  -H 'Content-Type: application/json' \
  -d '{"tenant":"gov","pack_ref":"car-register","commitment_key":"<64 hex>"}'
```

The commitment key is optional. Delivered, it exists only in memory and
arrives over the attested channel; omitted, the register derives one
from the master secret on its sealed volume, which is convenient and
right for a single-custodian deployment, and which `/api/v1/status`
reports as `derived` so nobody has to guess. Either way the register
records a check value, so a restart with the wrong key says the key is
wrong rather than reporting a corrupt store.

The register keeps its configuration on the sealed volume (see
[Restarts](docs/operations.md#restarts)), so a restart brings it back
without a new configure call, unless the commitment key was delivered:
that key is never written down.

Locally, without the platform:

```bash
(cd ui && npm ci && npm run build)
PORT=8080 REGISTER_DATA_DIR=./.data REGISTER_DEV_AUTH=1 \
REGISTER_SELF_CONFIGURE=1 REGISTER_PACK=packs/car-register/pack.json \
REGISTER_WEB_DIR=ui/dist go run ./cmd/register
```

Then open `http://localhost:8080/`. A development instance has nobody
to sign in, so the console offers stand-in personas instead.

### Environment

| Variable | Meaning |
| --- | --- |
| `PORT` | The host-network port the platform assigns. Required; there is no fallback. |
| `REGISTER_DATA_DIR` | The sealed volume. Default `/data`. The store marks the directory with its table layout (`layout` file, currently `2`); a directory written by another layout is refused at startup with a message saying so, because the SQL layer cannot alter columns in place. Start such a register on a fresh directory or restore from an export. |
| `REGISTER_WEB_DIR` | Where the built console lives. Default `/web`, which is where the image puts it. |
| `REGISTER_SITE_DIR` | An adopter site to serve in front of the register (see [Adopter site](#adopter-site)). Default `/site` when that directory exists; otherwise none. |
| `REGISTER_CLIENT_ID` | The identity-provider client the console signs people in as. Default `register`. A configure call with `client_id` replaces it and the register keeps that value across restarts, so one image serves every installation. |
| `PRIVASYS_APP_ID` | Set by the platform runtime: the app's identifier. The page asks the identity provider for a token whose audience is this app (`app:<id>`), which is what the runtime accepts on a direct name. |
| `REGISTER_SIGNIN_PROVIDERS` | On a direct adopter name, which federated identities the sign-in gate offers, comma-separated and in order (`github`, `google`, `microsoft`, `linkedin`). Empty offers every provider the identity provider has. An adopter whose people all use one work identity sets the one, e.g. `microsoft`. |
| `REGISTER_INSIGHTS` | `on` keeps counts of how the signed-in pages are used (`POST /api/v1/insights/reports`, read at `GET /api/v1/insights` by a role holding `insights`) and tells the pages to send them. Off otherwise. See [operations](docs/operations.md#usage-insight). |
| `REGISTER_OIDC_ISSUER` | Identity provider for bearer tokens. Default `https://privasys.id`. |
| `REGISTER_OIDC_AUDIENCE` | The audience bearer tokens must carry. On the platform it defaults to the app itself, `app:<id>` from `PRIVASYS_APP_ID`; elsewhere it is required unless `REGISTER_DEV_AUTH` is set. A bearer token must also be an access token (`typ` claim `at+jwt`) and carry an expiry. |
| `REGISTER_CHECKPOINT_INTERVAL` | Cadence for scheduled checkpoints. Default `24h`. |
| `REGISTER_MODE` | `active` or `standby`. |
| `REGISTER_PRIMARY_URL` | The active register a standby follows. |
| `REGISTER_SELF_CONFIGURE` | Boot straight into a working register instead of waiting to be configured. Development, and the standby role. |
| `REGISTER_DEV_AUTH` | Accept `dev:<sub>:<display>:<roles>` tokens instead of verifying them. Refused when the platform's callback credentials are present. |

## Signing in, and who holds which role

The console is served from the register's own root, out of the measured
image: the page a person runs is code a verifier can read, and no
unattested web server gets to serve it. The image declares, in a
measured label, the handful of paths that load without a sealed session
(the page and its assets). Everything under `/api` is sealed.

A person signs in with the Privasys Wallet. The browser then talks to
the register over a sealed session, end to end to the enclave, and the
enclave tells the register who is calling. The subject it names is the
register's own: no other service sees the same identifier for that
person, and the identity provider attaches no roles to it.

So the register keeps its own answer to "who may do what", and keeps it
the way it keeps everything else. A role is granted by a person, for a
reason, in a signed transaction; taking it away is another. The history
shows who made someone a registrar.

- The configure call can return a single-use **administrator
  invitation** (`"admin_invite": true`). Whoever opens the link and
  signs in holds the role that manages membership: the first role in
  the pack with the `members` permission, `operator` in the vehicle
  register.
- From there, administrators issue invitations for the other roles, or
  grant a role directly to a subject someone read off their own screen.
  An invitation's secret travels in the link's fragment and only its
  hash is recorded.
- Two roles a pack declares incompatible cannot be granted to the same
  person, and the last person who can manage membership cannot be
  removed.

On a **direct adopter name** (the owner's own hostname, where TLS ends in
the enclave with a publicly trusted certificate and the gateway only
splices), the wallet is not required. The console signs the person in
with a federated identity through the same Privasys ID frame, asks it
for a token whose audience is the page's own host, and sends that over
its own origin. The runtime verifies the token, replaces it with
`X-Privasys-Sub` and `X-Privasys-Attestation-Level` (`verified` for the
wallet, `unverified` otherwise), and the register records that level on
the identity (`assurance` in `/api/v1/me`), so a pack can keep its
consequential workflows wallet-only. Beside the subject, the first
request after a sign-in carries `X-Privasys-Email` (an address the token
said was proved) and `X-Privasys-Name` (percent-encoded UTF-8): the
identity provider keeps no profile, so no later request repeats them. The
register records both on first sight, keyed by the subject (the
`identities` table), and knows the person from the record afterwards
(`display` and `email` in `/api/v1/me`). The manifest opts in with
`surfaces.direct: "private"`; the page learns it is on a direct name from
`/app-config.js`.

Machines keep the other door: a bearer token from the identity
provider, whose roles the pack maps with `oidc_roles`. All doors lead
to the same role model.

## The console

The console is a static page and an ordinary client of the same API:
there is no privileged route into the register that only the console
can take. It shows the git-log view with filters, an object timeline
with diffs, transaction detail with the roots before and after, the
retention horizon report, the checkpoint chain, and the members of the
register with the invitations that are out.

Its proof view is the part worth looking at. It fetches an evidence
bundle and verifies it **in the browser**: it recomputes the Merkle
root from the proof, checks the register's Ed25519 signature over the
bundle, and checks the anchoring checkpoint. Nothing in that chain asks
the register to be believed.

The [`e2e/`](e2e) suite is what keeps that honest. It drives the page in
Chromium and Firefox against a real register, and most of it is
negative: it intercepts the evidence on its way to the page and edits
it — flips the answer, substitutes the root, rewrites the row, forges
the signature, detaches the anchor, truncates the proof — and requires
the page to catch each one, naming which check failed and why.

## Two images

Each release publishes two images under the same version:

| Image | Holds |
|---|---|
| `ghcr.io/privasys/register` | The engine: `register` and `register-verify`, a trust store and time zones. No pack, no console, no manifest. |
| `ghcr.io/privasys/container-app-register` | The showcase: built `FROM` that engine, by digest, with the reference pack, its `privasys.json` and the console at `/web`. |

Build an adopter image `FROM ghcr.io/privasys/register@sha256:…` so the
measured image holds nothing you do not use. The engine carries one label,
`org.privasys.config_api="POST /configure"`; the image built on it brings
the rest:

- **A pack**, baked at `/packs/<name>/pack.json` and named by `pack_ref`,
  or delivered inline as `pack` in the configure call.
- **A manifest**: its own `privasys.json`, embedded as the
  `org.privasys.manifest` label. Its `surfaces.static` lists the paths that
  load without a sealed session (your site's pages and assets); a register
  whose pack asks for step-up approvals also lists `/.well-known/privasys/`
  there and declares `POST /api/v1/step-up/answer` under `surfaces.public`.
- **A site**, at `/site` (see [Adopter site](#adopter-site)), or nothing:
  without one, the root answers with a short JSON description of the
  register, and the API is all there is.

The console is not in the engine. With no `/web`, its path answers 404
("no console in this build") and nothing else changes. A site that serves
the console, or loads the vendored sign-in client from `/vendor/`, copies
it from the showcase of the same version:

```dockerfile
FROM ghcr.io/privasys/register@sha256:…
COPY --from=ghcr.io/privasys/container-app-register@sha256:… /web /web
COPY packs /packs
COPY site /site
```

## Adopter site

An image built on the register (`FROM` the engine image, or this one) can put its own
front door in front of it: public pages rendered from templates at the
root, single-page shells under prefixes of its choosing, and the static
files they need. The register's own console moves to `/console`. The
register knows nothing of the adopter's domain; it serves what the
site directory declares, and everything under `/api` stays behind the
same authentication whatever the site says. The site is read once, at
startup, and any defect in it (a page naming a template that is not
there, a shell whose index is missing, a path that is the register's
own) stops the process before it listens, so a broken image fails its
readiness probe rather than serving half a site.

The site lives in `REGISTER_SITE_DIR` (default `/site` when it exists)
and is described by `site.json`:

```json
{
  "title": "Example Register",
  "pages": [
    {"path": "/", "template": "home.html", "title": "Home"},
    {"path": "/help", "template": "help.html", "title": "Help"}
  ],
  "shells": [
    {"prefix": "/workspace", "index": "app/index.html"},
    {"prefix": "/operations", "index": "app/index.html"}
  ],
  "static": {"prefix": "/static/", "dir": "static"},
  "console": "/console",
  "join": "/workspace/join"
}
```

- **Pages** are server-rendered with Go's `html/template` and need no
  JavaScript. Every `*.html` under `templates/` is loaded: files named
  by a page are page templates, the rest (a `layout.html`, partials) are
  shared. Each page is parsed on its own copy of the shared set, so
  pages may each define a `content` block for the layout to place:
  `{{define "content"}}…{{end}}{{template "layout.html" .}}`. A page
  receives `.Title`, `.Path`, `.Site` (the site title), `.Pages`,
  `.Register` (`Name`, `Version`, `State`, and `Title`, the pack's
  title once configured), `.Now`, `.Params` (the path's wildcards),
  `.Query` (the query string), `.Data` and `.Reads` (below). A page
  without reads holds no register data and renders before the configure
  gate lifts, like the console shell; pages are served `no-cache`.
- **Public data pages**: a page may read the register before it renders,
  through the public reader and under its rules (anonymous, public
  fields only), so the register's public face needs no JavaScript.
  Reads run in the order written; a value may name `{path.x}`,
  `{query.x}` or `{<read>.<dotted path>}` of an earlier read (an
  envelope stands for its `value`):

  ```json
  {"path": "/vehicles/{key}", "template": "vehicle.html", "title": "Vehicle",
   "reads": {
     "vehicle": {"class": "vehicle", "key": "{path.key}", "required": true},
     "fleet":   {"class": "fleet", "key": "{vehicle.fields.fleet_number}"},
     "inspections": {"class": "inspection", "match": {"vin": "{path.key}"}, "full": true},
     "results": {"class": "vehicle", "q": "{query.q}", "limit": 50}}}
  ```

  A read by `key` gives one record as `GET /public/v1/{class}/{key}` does
  (with its history), or nil. Otherwise it lists, as
  `GET /public/v1/{class}` does, with `q`, `match`, `limit` and
  `offset`; `full` reads each listed record whole. A `required` read
  that finds nothing makes the page a 404 that still renders, with
  `.Missing` true. A page with reads answers 503 until the register is
  open. Templates may call `dict`, `list`, `join`, `lower`, `upper`,
  `contains`, `hasPrefix`, `date` (a Unix time or an RFC 3339 or ISO
  date as "2 January 2006"), `kind` (string, number, bool, list, map,
  null), `json` and `default`.
- **Data**: `"data": {"form": "static/forms/vehicle.json"}` loads site
  JSON files at start, given to every page as `.Data.form`: labels and
  code lists the adopter owns.
- **Shells** answer for their whole prefix: `/workspace`, `/workspace/`
  and `/workspace/anything` all serve the declared index, `no-cache`,
  without a redirect, so a browser application routes under it. A shell
  may not take the root; declare a page for `/` instead. A page may take
  a shell's own path, or a pattern below it (`/vehicles`,
  `/vehicles/{key}`): the page answers there and the shell keeps the
  rest.
- **Static** files are served from the declared directory under the
  declared prefix: no directory listings, no dotfiles. Files under the
  subdirectories `immutable` names (by default `["app/assets/"]`, a
  shell's hashed build output; add a vendored design system's folder
  there) are served `public, max-age=31536000, immutable`; everything
  else `no-cache`.
- **Console**: `GET /console` (or the path named) serves the console
  shell. Its root-level files (`/assets/`, `/vendor/`, `/brand/`,
  `/favicon.svg`, `/app-config.js`) stay at the root, so the console
  build needs no change and the adopter's shells can read
  `/app-config.js` too.
- **Join**: when set, invitation links the register hands out (the
  configure call's administrator invitation, and `POST /api/v1/invites`)
  land on that page as `<join>/<id>#<secret>` instead of the console's
  `/#/join/<id>/<secret>`. The secret rides in the fragment either way.
- With no site, nothing moves: the console takes the root as before.

Paths the register owns (`/health`, `/readiness`, `/configure`,
`/version`, `/privasys.json`, `/app-config.js`, `/openapi.yaml` and
the `/api/`, `/tools/`, `/assets/`, `/vendor/`, `/brand/` subtrees)
cannot be declared by a site. The adopter image declares which of its
paths are readable without a session in its own manifest; the register
image's declaration covers only the console.

## The API

[`openapi.yaml`](internal/api/openapi.yaml), also served at
`/openapi.yaml`. In outline:

| Path | |
| --- | --- |
| `GET /api/v1/records` | list and filter a class |
| `GET /api/v1/records/{id}/history` | the timeline, with the transaction behind each version |
| `POST /api/v1/workflows/{name}/propose` | start a workflow |
| `PUT /api/v1/drafts/{id}` | save a draft, whole by revision or by section; a save over a colleague's change is 409, naming who and when |
| `POST /api/v1/tasks/{id}/decide` | approve or reject |
| `POST /api/v1/tasks/{id}/return` | send back to the proposer for more information |
| `PUT /api/v1/tasks/{id}/presence` | say you have a proposal open, every minute while it is, when you may decide it and it awaits a decision; its other approvers see you in `presence` until two minutes after the last (`DELETE` to leave at once). In memory only, at most 50 proposals per person, and it blocks no one |
| `GET /api/v1/documents/{digest}?task=` | a document, through the proposal that names it |
| `GET /public/v1/{class}`, `GET /public/v1/{class}/{key}` | the public reader: no sign-in, only the fields a pack marks `x-register.public` |
| `GET /id/{property}/{value}` | an identifier the register assigns: 303 to its record page (the site's `records`); another case or missing hyphens redirect to its written form; wrong check digits are 400 |
| `GET /api/v1/log` | the transaction log |
| `GET /api/v1/proofs/natural-keys/{class}/{key}` | presence or absence, with proof |
| `GET /api/v1/checkpoints` | the checkpoint chain |
| `GET /api/v1/audit/lineage` | the chain head, with the proof binding it to the live root |
| `GET /api/v1/audit/roots` | the recorded roots between two anchors |
| `POST /api/v1/audit/close` | verify the lineage, sign a new anchor, collect what it vouches for |
| `POST /api/v1/retention/prune` | apply a retention policy |
| `POST /api/v1/retention/erase` | erase a data subject |
| `GET /api/v1/export` | stream the ledger for backup or a standby |

Seven of these are also declared as MCP tools in
[`privasys.json`](privasys.json), so the developer portal, the CLI and
agents can drive the register without any register-specific code.

## Packs

A pack declares classes (JSON schemas with register annotations),
workflows, roles, saved queries and retention policies. It is data, and
it is committed to the ledger, so the rules a decision was taken under
are as auditable as the decision.

```json
{
  "name": "vehicle", "natural_key": "vin",
  "statuses": ["registered", "stolen", "exported", "scrapped"],
  "encryption": "none",
  "schema": { "type": "object", "properties": {
    "vin":  { "type": "string", "pattern": "^[A-HJ-NPR-Z0-9]{17}$",
              "x-register": { "queryable": true, "unique": true } },
    "make": { "type": "string", "x-register": { "queryable": true, "indexed": true } },
    "colour": { "type": "object",
                "properties": { "value": { "type": "string" }, "status": { "type": "string" } },
                "x-register": { "queryable": true, "member": "value" } }
  }}
}
```

A property whose value is an object, such as a record that keeps every
value in an envelope with its verification status, projects one scalar
member of it with `member`; the column takes the member's type.

Two rules the loader enforces and will not let you past: a property
marked as personal data cannot also be queryable, because a query
projection is plaintext; and a natural key cannot be personal data,
because it is an index term. See
[`packs/car-register/pack.json`](packs/car-register/pack.json) for a
complete one, and [docs/packs.md](docs/packs.md) for the reference.

## Verifying evidence

```bash
# once: keep the register's verification key
curl -H "$AUTH" https://<register>/api/v1/checkpoints/key > register.key

# thereafter, offline
register-verify bundle evidence.json --key register.key --checkpoint mine.json
register-verify chain   checkpoints.json --key register.key --log log.json
register-verify lineage lineage.json     --key register.key
```

`chain` with `--log` also checks that no entry has been removed from the
transaction log: sequence numbers are dense, so a hole shows, and
renumbering to close one changes every later row and therefore the root
a checkpoint already signed.

`chain` catches a fork: a register that served two different histories
has to have signed both, and two checkpoints claiming different roots for
one version is proof that it did. `lineage` goes further — it takes two
anchors and the roots between them and recomputes the chain, so it
catches a history rewritten *between* two honestly signed anchors.

## Resilience

Backups and the warm standby both use ledger-level export rather than
volume snapshots: a leaf export is engine-portable, restores verifiably
entry by entry, and produces a store whose root is the root it came
from. A standby that has finished a pull compares its own root with the
primary's and reports a mismatch rather than papering over it, because
a standby that cannot prove it matches is not a standby.

## Shape of the thing

Decisions, rather than gaps.

- **One active register, with a warm standby.** A register has a single
  writer by nature: the log is an order, and an order is easier to keep
  than to reconstruct. An action is already one atomic commit carrying
  the state it started from, which is the hard part of replication, so
  scaling out when a deployment needs it is a normal piece of work
  rather than a redesign.
- **The core does what the SQL dialect does not.** The embedded engine
  has no foreign keys, column defaults or multi-statement transactions.
  Referential rules, natural-key uniqueness and the ordering of a
  governance action therefore live in the register, where they can
  return an explanation instead of a constraint violation. The unique
  indexes the engine does provide are kept as well: the index is the
  guarantee, the check is the message.
- **Payloads are JSON, not columns.** A record is validated against its
  schema and stored whole; only the properties a pack marks queryable
  are projected into a table. That is what lets a schema change without
  a migration, and what keeps personal data out of the query surface.

## Limits

Worth knowing before relying on any of it.

- **Creating the catalogue moves the root without a transaction.** Base
  tables and per-class query tables are structure rather than state.
  This happens at bootstrap and when a pack changes which properties
  are queryable; the schema transaction that follows records a
  fingerprint of what was created, so the step is not invisible.
- **Historical reads are as strong as the roots you anchored.** Live
  reads are bound to the in-memory root and cannot be rolled back while
  the process runs. A backend that replays a complete old store
  together with its matching internal checkpoint is not locally
  detectable; closing that is what the customer-held checkpoints do, and
  they only do it if you keep them.
- **Not certified, not independently audited.** The confidentiality of
  data at rest is the confidential VM's encrypted volume, not this
  application. What this application adds is integrity, attribution,
  and evidence a reader can check without trusting it.

## Licence

AGPL-3.0 — see [LICENSE](LICENSE).
