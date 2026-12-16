# Pack reference

A pack is the declarative definition of one register: what it holds,
who may do what to it, under which procedure, for how long, and which
questions it will answer. It is data, validated on load and committed
to the ledger, so the rules a decision was taken under are as auditable
as the decision itself.

The complete example is
[`packs/car-register/pack.json`](../packs/car-register/pack.json).

## Document

```json
{
  "name": "car_register",
  "title": "National vehicle register",
  "version": "1.0.0",
  "description": "…",
  "tenant": "gov",
  "roles":     [ … ],
  "classes":   [ … ],
  "workflows": [ … ],
  "queries":   [ … ],
  "retention": [ … ],
  "seed":      { … }
}
```

`name` must match `^[a-z][a-z0-9_]{0,47}$`; it becomes part of SQL
identifiers, so it is deliberately narrow. The directory a pack is
baked into may be named more freely: the vehicle register is
`packs/car-register/`, referenced as `pack_ref: "car-register"`.

The loader refuses unknown fields anywhere in the document. A pack that
appears to declare something the register does not implement would be
worse than one that fails to load.

## Classes

```json
{
  "name": "owner",
  "title": "Owner",
  "natural_key": "reference",
  "statuses": ["active", "closed"],
  "initial_status": "active",
  "encryption": "subject",
  "schema": { … }
}
```

| Field | |
| --- | --- |
| `natural_key` | The property that identifies a record within its tenant. Optional. Uniqueness is enforced, and the key becomes provable in its own right: an absence proof answers "was this ever registered here". |
| `statuses` | The closed set of lifecycle states. A status change appends a version like any other change. |
| `encryption` | `none`, `tenant`, `class` or `subject`. A subject scope gives each record its own key, which is what makes per-person crypto-erasure a single key deletion. |
| `schema` | JSON Schema, in the subset below, with `x-register` annotations. |

### The schema subset

Supported keywords: `type`, `title`, `description`, `enum`, `const`,
`required`, `properties`, `additionalProperties`, `items`, `minItems`,
`maxItems`, `uniqueItems`, `minLength`, `maxLength`, `pattern`,
`format`, `minimum`, `maximum`, `exclusiveMinimum`,
`exclusiveMaximum`, `multipleOf`, `x-register`.

Types: `object`, `array`, `string`, `number`, `integer`, `boolean`,
`null`. Formats: `date`, `date-time`, `email`, `uri`, `sha256`.

Anything else is refused at load. A schema is a ledger object: once
committed, a record validated against it must keep validating the same
way on every later build, and a large validator with its own release
cadence is a poor fit for that promise.

### `x-register` on a property

| Field | |
| --- | --- |
| `pii` | Personal data. Encrypted under the class's data-encryption key, redacted for roles without clearance, and destroyed by an erasure. |
| `queryable` | Projected into the class's query table so SQL can filter, sort and count on it. |
| `indexed` | A secondary index on the projected column. |
| `unique` | A unique index, and a core-level check that gives a readable error before the constraint fires. |
| `column` | Override the projected column name. The names `object_id`, `tenant`, `status` and `updated_at` belong to every query table and are refused. |
| `member` | Project one scalar member of an object-valued property instead of the object. A record that wraps every value in an envelope `{"value": …, "status": …}` sets `"member": "value"`; the column takes the member's type, and an envelope that is absent or lacks the member projects the column's zero value. The property must be an object that declares the member, and the member must be a scalar. |
| `reference` | The class this property points at. The core enforces the referential rule the SQL layer has no foreign keys for, including against records created earlier in the same write set. |
| `public` | Shown to anyone, without signing in, by the public reader (`GET /public/v1/{class}` and `/public/v1/{class}/{key}`). A class with no public property is not read there. An envelope shows its value and status only; inside a group, an entry shows its public members. A search matches the start of the natural key and any public text column, ignoring case. |

Two combinations the loader refuses: a property that is both `pii` and
`queryable`, because a query projection is plaintext and everything in
it is readable by every query the register can run; and a `natural_key`
that is `pii`, because a natural key is an index term.

## Workflows

```json
{
  "name": "ownership_transfer",
  "title": "Ownership transfer",
  "class": "vehicle",
  "action": "update",
  "propose_roles": ["citizen", "clerk", "registrar"],
  "approve_roles": ["registrar"],
  "independence": true,
  "auto_approve": true,
  "message": "Transfer {{object.natural_key}} to {{payload.buyer_reference}}",
  "counterparty": { "field": "buyer_sub", "prompt": "…" },
  "input":      { … },
  "conditions": [ … ],
  "effects":    [ … ]
}
```

| Field | |
| --- | --- |
| `action` | `create`, `update`, `status` or `correct`. Decides whether a proposal needs a target record and what the default effect does. |
| `independence` | Refuses an approval from the proposer, whatever roles they hold. |
| `auto_approve` | A proposal that satisfies every condition is committed under policy, in a second transaction authored by `policy` rather than folded silently into the first. A failing condition routes it to a human instead.  A change to an existing record may carry `expected_version`, the version the proposer reviewed: if the record has moved on, the proposal is refused with 409 and nothing is recorded, and an identical retry returns the earlier outcome instead of applying twice. Not available with `counterparty` or with sealed fields in the proposal. |
| `evidence` | Documents that must accompany a proposal, as SHA-256 digests. The register records that a document with this digest was presented, never the document. |
| `counterparty` | Names the proposal property carrying a second party's subject. Only that party can accept, whatever roles they hold. |
| `input` | A schema for proposals that carry something other than a whole record. Without it, `create`, `update` and `correct` validate the payload against the class schema at proposal time. |
| `message` | The commit-summary template. Required: a workflow that cannot say what it did has no business committing. |

### Work waiting for each role

`GET /api/v1/me/work-counts` tells a person who holds several roles how much waits under each before they switch: `{"roles": [{"role", "waiting", "review", "records"}], "counterparty"}`, computed for each held role as if acting in it. `review` counts the proposals awaiting a decision in the workflows the role decides (less the person's own where the workflow asks for `independence`). `records` counts what the pack names as that role's work, within its scope:

```json
"work_counts": [
  { "role": "clerk", "name": "open_cases", "class": "case", "match": { "state": "open" } }
]
```

`status` (one of the class's statuses) and `match` (its queryable properties) filter as on a list, and the pack is refused when either names something the class does not have; a role that does not read the class counts none; each count stops at 1000. `waiting` is their sum. `counterparty` counts proposals waiting on the person's own answer, whatever role they act in. Counts only: nothing about the items.

### Conditions

```json
{
  "id": "no_open_lien",
  "description": "A vehicle under an undischarged lien needs a registrar's decision",
  "sql": "SELECT COUNT(*) FROM `q_lien` WHERE vehicle_id = {{object.id}} AND status = 'open'",
  "expect": "zero",
  "on_fail": "review",
  "message": "an undischarged lien is recorded against this vehicle"
}
```

A condition is a single `SELECT` returning one value. `{{…}}`
references are substituted **as SQL literals**, so a value in a
proposal can be a value in the query and never syntax. `expect` is
`zero` or `nonzero`; `on_fail` is `review` (route to a human) or
`reject` (refuse outright). Conditions run at proposal and again at
decision.

### Effects

An empty `effects` list means the default for the action: write the
proposed record.

| Type | |
| --- | --- |
| `record` | Create, update or move the target record, per the action. |
| `set_status` | Move a record to a status. `target` templates the record; `class` names its class when it is not the workflow's. |
| `create_object` | Create a companion record of another class from a templated payload. With `optional`, a record whose natural key already exists is left as it is; one that was erased is refused. |
| `open_link` | The same, for a link record such as an ownership. |
| `close_link` | Find the matching link through the class's query table, apply `set` to its payload, and optionally move it to `status`. `optional` tolerates finding nothing. |

### Template references

`{{payload.<field>}}`, `{{value.<field>}}` (the field's `value` member when it is an envelope, otherwise the field), `{{object.id}}`, `{{object.natural_key}}`,
`{{object.class}}`, `{{object.status}}`, `{{task.id}}`,
`{{actor.sub}}`, `{{actor.display}}`, `{{actor.role}}`, `{{tenant}}`,
`{{today}}`, `{{now}}`, and `{{created.<class>.id}}` for a record
created by an earlier effect in the same approval.

## Roles

```json
{
  "name": "clerk",
  "title": "Counter clerk",
  "oidc_roles": ["register:clerk"],
  "permissions": ["read:vehicle", "propose:first_registration"],
  "pii": true,
  "incompatible_with": ["registrar"]
}
```

Permissions are a bare verb or `verb:scope`; `verb:*` grants the verb
over every scope. The verbs are `read`, `propose`, `approve`,
`explorer`, `proofs`, `checkpoints`, `retention`, `erasure`, `schema`,
`keys`, `admin`.

`pii` clears the role to see personal data in the clear. A role without
it sees those fields named in `redacted` rather than silently dropped.

`incompatible_with` is separation of duties. A caller who holds two
incompatible roles is refused outright rather than acting under the
more powerful of the two: a breach the system does not notice is not a
control.

`history_actors: true` shows the role who made each change, in the
histories and logs it may already read: the author's name and email
from their sealed profile, and the organisation they acted for (recorded
with the change as `author.organisation`; for a change made before that
was recorded, the organisation they belonged to then, when known). A
history entry and a transaction carry it as `actor`; the log as
`actors`, by transaction id. A history entry whose version an approval
wrote also carries `proposer_actor`: who filed what was approved, beside
who decided it (or nobody, when it was approved under policy). Without the flag a change names its author
by subject and role only, which is all a transaction ever holds: a name
in it could not be erased. When a person's profile is erased, their
changes go back to naming a subject. Changes the register makes on its
own (system authors, approvals under policy) have no actor.

### What a change wrote

The log, a transaction and a record's history serve each transaction's
write set as far as the reader may read it. A write to a record (its
object, versions, natural key or projection) keeps its values for a
reader who may read the record's class within their scope; any other
write keeps them only for a role that holds both `admin` and `pii`.
Otherwise the write keeps its table, key and whether it deletes, and its
values give way to a `summary`: the columns, the size and a SHA-256
digest. An auditor checks what changed, and when, without reading it.

### The console

```json
"console_roles": ["operator", "auditor"]
```

names the roles the register's console is open to: `GET /api/v1/me`
says `console: true` or `false`, and the console shows itself only when
it is open. An empty list switches the console off: its page is not
served at all. Absent, every role may use it. The console is a view of
the API, and every call it makes is checked as any other is: this
setting says who is offered it, not what they may do.

### Invitation rules

An organisation's administrator invites colleagues into it. A pack can let
another role invite people into an organisation it does not administer:

```json
"invitations": [{ "inviter": "fleet_manager", "role": "driver", "class": "fleet" }]
```

A holder of `inviter` may then invite someone to `role` into the
organisation whose key is the natural key of a record of `class` within
the inviter's scope: here, a fleet manager invites the drivers of a fleet
it manages. Outside its scope, or to another role, the
invitation is refused.

### Managing the members of some roles

The `members` permission manages every role. Narrowed to a role,
`members:<role>`, it manages that role only, under the role that carries
it; `members:*` reaches every role, and so also the roles that manage
members:

```json
{ "name": "licensing_clerk", "permissions": ["read:*", "members:dealer", "members:inspector"] }
```

For a role it manages, the holder may invite someone, by link or by email;
list and withdraw the invitations it issued; list who holds it
(`GET /api/v1/members` shows those grants only); take it from a person or an
organisation, saying why; and record an organisation. An invitation into an
organisation is refused unless the holder manages every role the organisation
holds, and it stops being valid if the organisation takes on another role
before it is accepted. Granting a role directly, invitations to an
appointment, wallet bindings, unbinding an appointment and removing a person
from an organisation stay with the bare `members` permission or the
organisation's administrator. A pack that names an undeclared role here does
not load.

### Who sees an invitation

Each party sees the invitations it issued, and only those.
`GET /api/v1/invites` lists, and `DELETE /api/v1/invites/{id}` withdraws,
the invitations issued under the role the caller acts in, for its firm, so
two firms holding one role are two parties and neither sees the other's
invitations. The issuer always sees their own. An invitation into an
organisation that holds the role belongs to that organisation's current
members acting in the role. Any other belongs to the members of the
organisations through which the issuer holds the role; to everyone acting
in it when the issuer holds it by a grant of their own (a fleet operator
sees what fleet operators issued, whoever it was for); and otherwise to
the issuer alone, as when they have left the firm through which they held
it. Organisations are read when the list is asked for.
An organisation's administrator also sees and withdraws the invitations its own people issued
into the organisation, a fellow administrator's included; an invitation the
operator issued into the fleet stays the operator's. The issuing role is the
author's role on the invitation's transaction, so this covers invitations
issued before the rule.

A role with the `invitations` permission lists every invitation of the
register, and withdraws none: oversight of who is being let in. Who an open
invitation is for, and the name of who used one, are shown to such a role
only when it is cleared for personal data (`pii`). The invitations the
register issued itself, such as the first administrator's, are listed to
oversight only.

Each invitation carries `issued_under` (the role, or `system`), its
`organisation` and `organisation_admin`, and while it is open the
`organisation_roles` the organisation holds, which joining gives; a used
one carries `used_by_display`, the recorded name of who used it. To the
issuing party, and to oversight cleared for personal data, each also
carries `created_by_display`, the recorded name of who issued it: a member
of an office who wants a colleague invited sees whom to ask.

`DELETE /api/v1/invites/{id}` takes an optional `reason` (at most 255
characters, in the query or a JSON body). A withdrawn invitation then
carries `revoked_at`, `revoked_by` and `revoked_reason`, and
`revoked_by_display` under the rule for `used_by_display`; the transaction
carries the reason in its body and relates to `invite:<id>`. The reason is
kept for good and cannot be erased: say why without naming anyone.
Invitations withdrawn before these were kept carry none of them.
An emailed invitation is reminded once by the register, a week after it was
issued, if it is still open. The party that issued it may also remind the
person by hand with `POST /api/v1/invites/{id}/remind`, while it is open and
holds who it is for, at most once a day (the register's own reminder counts),
and the register's own reminder is not sent after one by hand. The reminder
goes through the same sender, an `invite.remind` transaction relates to
`invite:<id>` and names who sent it, and the answer is `{"invite"}`. If the
sender refuses, the call fails with its error (502) and nothing is recorded;
once the sender takes it, the reminder is recorded even if the invitation
was answered meanwhile. The two reminders never both go out.
Each emailed invitation carries `reminded_at`, when the person was last
reminded, for whoever lists it. The register does not know whether an email
arrived: undeliverable reports go to the sending mailbox, which it does not
read.

`POST /api/v1/invites` takes an optional `renews`, the id of an invitation
the new one replaces. The caller's party must have issued it, under the
rule above; nobody may have used it; and the new invitation must be for the
same organisation, role and appointment, and for the same person: an
emailed invitation is renewed by email to the same address, and only
while the register still holds it (once an invitation expires or is
withdrawn, who it was for is destroyed, and it is issued afresh instead);
a link is renewed by a link. If it is still open it is
withdrawn in the same transaction, its `revoked_reason` naming the renewal.
The new invitation carries `renews`, the old one `renewed_by`, and the
renewal's transaction relates to `invite:<old id>` as well as its own. An
invitation is renewed once: renewing it again is refused, so renew the
renewal instead.

`GET /api/v1/organisations/{key}/members` carries each person's recorded
name as `display`.

### Who sees an organisation's people

`GET /api/v1/organisations/{key}/members` is open to every person of the
organisation, administrator or not, to read: colleagues know who else is
there and whom to ask. What each reader sees:

| Reader | `roles` of each person | `display` |
|---|---|---|
| An administrator of the organisation, or the bare `members` permission | Every role the person holds in the register | Shown |
| Another person of the organisation | Only the roles the organisation gives | Shown |
| A role with `organisation_members` | Every role the person holds in the register | Only for a role with `pii: true` |

Naming an administrator and removing a person stay with the
organisation's administrators and the bare `members` permission. A role
with `organisation_members` lists the people of every organisation of the
register, and changes none: oversight of who belongs where, as
`invitations` is of who is being let in, and with the same rule on names.
Anyone else is refused.

With `"organisations": {"class": …, "member_emails": true}` the list also
carries each person's `email`: the address their identity provider
asserted at sign-in, from the profile the register already keeps sealed
(nothing new is kept, and erasing the profile removes it here too). It is
shown to the organisation's administrators and to a role with the
`member_emails` permission, either cleared for personal data
(`pii`). Off, which is the default, no list carries an email. The
permission adds emails to the lists a role already reads: to see every
organisation's, a role also needs `organisation_members`.

An organisation's administrators, and the bare `members` permission, name
and stand down its administrators (`POST /api/v1/organisations/{key}/admins`,
`{"sub", "admin", "reason"}`). A firm whose administrators have all stopped
answering needs someone outside it to name one: a role with
`organisation_admins` may, in an organisation all of whose roles it manages
(the rule for inviting people into one), and only to name one, saying why.
The reason is kept in the transaction, which relates to the organisation.
Standing an administrator down, removing a person and reading the
organisation's people stay as they are.

#### Access levels

An organisation's administrators give each of its people an access level,
"Read only" or "Read and write" for instance, which the pack declares:

```json
"organisations": {
  "class": "organisation",
  "default_level": "read_only",
  "levels": [
    {"name": "read_only", "title": "Read only",
     "deny": ["propose", "approve", "members", "invite", "import", "upload", "accept"]},
    {"name": "read_write", "title": "Read and write", "deny": []}
  ]
}
```

A level only takes away, and only from the roles a person holds through
their organisation (`organisation_roles` narrows that to some of them):
a role granted in person or given by an appointment keeps everything.
Each `deny` entry removes a permission as the roles list it: a bare verb
or `verb:*` removes the verb over every name, `verb:name` that one
permission (refused when a narrowed role grants the verb over every
name, since it would remove nothing). Four words remove acts no
permission gates: `invite` (through the pack's invitation rules too),
`import` (from a source), `upload` (a document), and `accept`:
answering a two-party proposal as its named counterparty, accepting or
declining. The first three are removed while the person acts under a
narrowed role; `accept` is the person's own answer, so it is removed
whatever role they act under. The pack is refused when an entry is
neither one of the four words nor a verb some role grants, so a
misspelt entry cannot leave a level taking nothing away. An
administrator acts whatever their level, so an organisation always has
someone who can, and a person with no level keeps everything, as before
levels. A person whose level the pack no longer declares keeps nothing
their organisation's roles give, nor any of the four acts, until an
administrator gives them a declared level.

An invitation into an organisation may name a level (`"level"` on
`POST /api/v1/invites`), when the inviter administers the organisation
or holds the bare `members` permission; anyone else who may invite
names none. One that names none gives `default_level`, where that
narrows one of the organisation's roles. The organisation's first
person administers it and is invited at no level. The level is
the person's once they join, shown on their affiliation (`level`) and
on the organisation's members list. Its administrators, and the bare
`members` permission, change it with
`POST /api/v1/organisations/{key}/levels`, `{"sub", "level", "reason"}`,
an empty level removing it; the change is an `affiliation.level`
transaction relating to the organisation. `GET /api/v1/me` carries the
caller's level on the principal, the declared `levels` and the
`default_level`, and a refusal names the level that caused it.

Every change to an organisation's membership relates to it by ref,
`{"type": "relates", "target": "organisation:<key>"}`: an invitation into
it issued, withdrawn or used, an administrator named or stood down, a
person removed, a role withdrawn from it. A role that reads the log
(`explorer`) reads an organisation's membership history with
`GET /api/v1/log?ref_type=relates&target=organisation:<key>`. Transactions
about an invitation also relate to `invite:<id>`. The ref names the
organisation's key, never a person; changes made before the refs were
written carry none.

`GET /api/v1/organisations/{key}/history?limit=&offset=` lays those
changes out to read, newest first: `{"entries": [{"txid", "kind", "at",
"summary", "author": {"sub", "role", "organisation"}, "actor", "invite"}]}`,
with `actor` (name, email, organisation) for a role marked
`history_actors`. The explorer and a role with `organisation_members` read
any organisation's. Its own people read it as
`"organisations": {"history": …}` says: `"admins"`, its administrators;
`"members"`, all of them; absent, none of them. Another organisation's
people never do.

### How a role is held

`held` says where a role comes from: `person` (the default), granted to
one named person; `organisation`, held by an organisation whose members
inherit it; `either`; or `appointment`, given by an appointment record.

### Appointments

An appointment is a record that names a role, held personally by the one
person bound to it, for as long as the record is current. A designated
driver appointed to one fleet drives for that fleet only, and colleagues
at their own firm inherit nothing:

```json
"appointments": [
  { "class": "driver_appointment", "role": "designated_driver",
    "keys": ["fleet_number"], "ended_by": "ceased_on" },
  { "class": "inspector_appointment", "role_property": "kind",
    "roles": { "BRAKES": "brake_inspector", "EMISSIONS": "emissions_inspector" },
    "keys": ["fleet_number", "vin"] }
]
```

| Field | Meaning |
|---|---|
| `class` | The appointment class. Needs a natural key; one entry per class. |
| `role` | The role every record of the class gives. Or: |
| `role_property`, `roles` | The property whose value names the role, and the role each value gives. |
| `keys` | The properties a scope compares against when the person acts under the role. |
| `ended_by` | Optional. A property that ends the appointment when it holds a value. |
| `holder_property` | Optional. A property holding the subject of the person the record appoints: see **Naming the holder**. |

Every role an appointment gives is declared `"held": "appointment"`.

A record is **current** while it is in its class's initial status, its
head version is not pruned, the record is not erased, and `ended_by`
(when named) is empty. The person bound to a current record holds its
role. When the record leaves its initial status, or `ended_by` is set,
the role lapses at once: no further transaction is needed, because the
register reads the record whenever it asks what a person holds.

**Binding.** A person is bound to a record by accepting an invitation to
it: `POST /api/v1/invites` with `role` and `appointment_key` (the
record's natural key; `appointment_class` when several classes give the
role), as a link or by email. Whoever manages members may invite to any
appointment. An invitation rule whose class is an appointment class lets
another role invite to the records within its scope:

```json
"invitations": [{ "inviter": "fleet_manager", "role": "designated_driver", "class": "driver_appointment" }]
```

The invitation is refused when the record has ended, gives another role,
or is already held: one person per appointment. Acceptance is a
transaction with a message, refused if the role would breach the
person's `incompatible_with`. Whoever manages members may unbind the
holder before the record ends, saying why:
`DELETE /api/v1/appointments/{class}/{key}/holder?reason=…`.

**Naming the holder.** When the person is already a member and their
subject is known, the record can name them instead of an invitation. With
`"holder_property": "holder"`, a record whose `holder` holds a subject binds
that person in the commit that writes the record, as an accepted invitation
would: the role, its lapse with the record and its scope by `keys` are the
same, and `granted_by` is whoever proposed the record. Amending the record
to name someone else moves the holding; clearing the property ends it. The
write is refused when the person has never signed in to the register, was
erased, is not yet a member (no role and no organisation), or would breach
`incompatible_with`, and when the record is held by someone who accepted an
invitation to it. Who may name a holder is who may write the record, within
their scope. Invitations to a record that names nobody work as before, and
one naming a holder takes none. The holding is listed with `"named": true`
(in `/api/v1/me`, the person's appointments and the members listing), and
`DELETE …/holder` refuses it: amend the record instead. The property must be
none of the natural key, `role_property`, `ended_by` and `keys`.

**Scopes.** When the acting role is held by appointment, a scope compares
the record against the values of `keys` on the person's current
appointments for that role (all of them, when they hold several),
instead of their organisations' keys. Scope declarations are unchanged:

```json
{ "class": "fleet", "roles": ["designated_driver"], "property": "fleet_number" }
```

A pack whose scoped roles are all held by appointment needs no
`organisations`.

`GET /api/v1/me` lists the person's current `appointments` (class, key,
role, and the values of `keys`), and `GET /api/v1/members` lists each
current holding with the `appointment` that gives it.

### Scopes through another record

A scope limits a role, in one class, to the records of the person's
organisations: `property` holds an organisation's key. With `via`,
`property` holds the natural key of a record of the `via` class, and the
record is in scope when that one is, under its own class's scopes: a
vehicle is in scope when its fleet is.

```json
{ "class": "vehicle", "roles": ["fleet_manager"], "property": "fleet_number", "via": "fleet" }
```

**A link record that names the record.** With `via_property`, the link
runs the other way: a record of the `via` class whose `via_property`
equals this record's `property`, and which is in scope under its own
class's scopes, brings this record into scope. Several link records can
name the same record over time. With `via_current: true`, only link
records in their class's initial status count, so closing the link record
ends the access at once. A repairer reads an asset while an open repair
order of its firm names it:

```json
{ "class": "repair_order", "roles": ["repairer"], "property": "repairer" },
{ "class": "asset", "roles": ["repairer"], "property": "asset_no",
  "via": "repair_order", "via_property": "asset_no", "via_current": true }
```

`via_property` is a queryable (`x-register.queryable`) property of the
`via` class that is not personal data. `via_property` and `via_current`
need `via`, and `via_current` needs the `via` class to have statuses.

## Step-up: acts approved on a wallet

A signed-in session says who is at the keyboard. For the acts that carry
the most weight, a pack can ask for more: that the person approves the act
itself, at the time, on the wallet bound to them, with their fingerprint or
face. `step_up` names those acts:

```json
"step_up": {
  "workflows": ["first_registration", "scrappage"],
  "decisions": ["approve", "reject", "return"],
  "propose": false,
  "grant_roles": ["registrar"],
  "revoke_roles": ["registrar"],
  "erasure": true,
  "assurance": "device"
}
```

- `workflows` and `decisions`: a reviewer's decisions on these workflows
  (all three when `decisions` is absent). `propose: true` adds proposing
  into them. A decision made under policy is not a person's act and needs
  nothing.
- `grant_roles` and `revoke_roles`: granting these roles, directly or by an
  invitation to them, and removing them, directly or by ending an
  appointment that confers them.
- `erasure`: every erasure of personal data, of a record or of a profile.

**How an act is approved.** The register computes the act's digest: the
SHA-256 of the act, the register, the tenant, the acting member and the
request it is about to commit (for a decision, also the task as it stands).
It sends the member's wallet, through the platform, an approval: a title
and a few labelled lines saying what is being approved, the digest, and
the assurance asked. It answers `428` with `error: "step_up_required"`,
`approval_id`, `summary`, `assurance`, `push_sent` and `expires_at`. The
wallet asks the register whether the approval is still open
(`GET /.well-known/privasys/approval?id=…&digest=…`), shows it, and
delivers the identity provider's signed answer to
`POST /api/v1/step-up/answer`. The wallet calls both without signing in,
so the app's manifest declares them: `/.well-known/privasys/` as a static
surface, and the answer as a public route
(`"public": [{"method": "POST", "path": "/api/v1/step-up/answer"}]`); the
platform refuses a static surface under `/api`. The page polls
`GET /api/v1/step-up/{approval_id}` (`pending`, `approved`, `declined`,
`expired`) and, once approved, sends the same request again with the header
`Step-Up-Approval: <approval_id>` (or the query parameter
`step_up_approval`, for a transport that sets no headers). The answer never
passes through the browser. The register checks it was signed by the
identity provider for this app, answers this approval, approves this very
act on a wallet bound to the member at the assurance asked, and has not
been used, and commits. The transaction's envelope keeps the `approval`
(act digest, approval, wallet, assurance, time, and the signed answer as
the receipt), and the approval is spent: it never admits a second act. A
changed request (another decision, another reason) needs a fresh approval.
Acting with no wallet bound is refused with `412` and
`detail: "wallet_not_bound"`. An act refused on its merits (no permission,
out of scope, invalid) is refused before any approval is asked.

`assurance` is `device` (face or fingerprint on the phone, the default) or
`gov-presence` (also a live match against the person's verified identity
document).

**Binding wallets.** A member binds wallets as they would register
devices, by linking their Privasys ID from their own signed-in session:
the page asks for a single-use nonce (`POST /api/v1/me/wallets/nonce`),
the wallet links with it, and the page sends the identity provider's token
for that link (`POST /api/v1/me/wallets` with `id_token`, `nonce` and an
optional `label` such as "Work phone"). The register checks the token
(signature, this register's client, the nonce, a WebAuthn confirmation)
and binds the person's subject. A member may bind several, and any of them
approves (the one used last is asked first); a wallet serves one member.
The member lists theirs (`GET /api/v1/me/wallets`: label, `bound_at`,
`last_used_at`) and removes one (`DELETE /api/v1/me/wallets/{wallet}`).
Administrators (`members` permission) list them for everyone or one member
(`GET /api/v1/wallet-bindings?member=…`) and remove one wallet, with a
reason, leaving the member and their other wallets as they are
(`DELETE /api/v1/wallet-bindings/{member}/{wallet}?reason=…`), say for a
lost phone. Each binding and removal is a transaction, and can be written
to the member and to administrators, so a binding nobody expected is
noticed:

```json
"notifications": [
  { "on": "wallet:bound", "to": [{ "member": true }, { "role": "operator" }], "template": "wallet-bound" },
  { "on": "wallet:removed", "to": [{ "member": true }], "template": "wallet-removed" }
]
```

The templates read `.Member` (the member's name), `.WalletLabel`, `.At`
and `.Reason`. `GET /api/v1/me` says `step_up: true` and the caller's
`wallet` (`state`: `none` or `bound`, and `count`).

The configure call names the platform's control plane
(`step_up_platform_url`), which pushes approvals to wallets, and the
identity provider (`step_up_issuer`, the sign-in issuer by default). The
register calls the control plane with its own attested identity, so it
holds no secret for this. With development sign-in, a stand-in approves
everything at once and binds the wallet `dev-wallet:<sub>`, or
`dev-wallet:<sub>:<label>` when the binding gives a label.

## Notifications

A pack can have the register write to people when a workflow event
happens:

```json
"notifications": [
  { "on": "first_registration:approved", "template": "vehicle-registered",
    "to": [{ "proposer_organisation": true }, { "role": "fleet_manager" }] },
  { "on": "first_registration:returned", "template": "more-information",
    "to": [{ "proposer": true }] }
]
```

| Field | Meaning |
|---|---|
| `on` | `<workflow>:<event>`, the event one of `proposed`, `approved`, `rejected`, `returned`. A proposal approved under policy is `proposed`, then `approved`. A counterparty who declines is `rejected`. |
| `template` | The site's email template `emails/<template>.html`. Its `<title>` is the subject. |
| `to` | Recipient rules, each setting one of: `role` (everyone the register gives that role, by grant, organisation or appointment, whose scope admits the record), `proposer_organisation` (every member of the proposer's organisation), `proposer`, `list` (a named list of addresses in the installation's email settings; see Checkpoints). |

Recipients are resolved once the event's transaction has committed,
from what is true then. Each person receives one email, at the address
the register holds for them; a person with none is skipped. Roles an
identity provider asserts at sign-in are not known to the register and
reach nobody. Sending never touches the transaction: each email is tried
three times and failures are logged. When a notice has reached anyone,
the history records `Notified N people: <workflow> <event>, <class> <key>`
as a `notification.sent` transaction, never who or where. A register
without an email sender skips notifications silently.

The template receives `WorkflowTitle`, `Workflow`, `Event`, `ClassTitle`,
`Class`, `Key` (the record's natural key), `TaskID`, `Reason` (the
reviewer's, on a rejection or return), `RecipientName`, `Public` (the
record's public fields, for a class that has any), `RecordURL` (the
page the site's `records` names for the class, on the register's
address, when there is one), and the sender's `BaseURL`, `Office`,
`OrganisationName`, `SupportEmail` and `TestNotice`. Nothing else of the
record reaches an email.

### Checkpoints

The register signs a checkpoint of its state every
`REGISTER_CHECKPOINT_INTERVAL` (24 hours by default). A pack can have
each one emailed to the people who keep checkpoints outside the
register, with the signed checkpoint attached, so they can verify the
register offline later:

```json
"notifications": [
  { "on": "checkpoint:scheduled", "template": "checkpoint",
    "to": [{ "list": "checkpoint-keepers" }, { "role": "auditor" }] }
]
```

The events are `checkpoint:scheduled` (the register's own, on its
interval) and `checkpoint:manual` (one asked for through the API). A
checkpoint names a `role` or a `list`, never a proposer or a member. A
`list` is a named list of addresses the installation keeps in its
email settings, for mailboxes that are not members of the register; the
pack names the list and each installation sets its own addresses with
configure:

```json
{ "mail_lists": { "checkpoint-keepers": ["checkpoints@example.org"] } }
```

A list given replaces the one held; an empty one removes it. The
template receives `Checkpoint` (`Register`, `Version`, `Root`, `Head`,
`Reason`, `ImageDigest`, `IssuedAt` and `KeyID`) with the sender's own
fields, and the email carries the signed checkpoint as
`<register>-checkpoint-<date>-v<version>.json`, exactly as
`GET /api/v1/checkpoints/latest` serves it. Nothing is recorded in the
history: the record would move the register past the state the
checkpoint has just signed.

## Saved queries

```json
{
  "name": "vehicles_ever_owned_by",
  "title": "Vehicles ever owned by a party",
  "roles": ["registrar", "auditor", "police", "dpo"],
  "params": [ { "name": "owner_id", "type": "string", "required": true } ],
  "sql": "SELECT v.vin, o.from_date, o.to_date FROM `q_ownership` AS o JOIN `q_vehicle` AS v ON v.object_id = o.vehicle_id WHERE o.owner_id = {{param.owner_id}} ORDER BY o.from_date"
}
```

The register accepts no SQL from callers. It runs the queries a pack
declared, with typed parameters (`string`, `integer`, `number`)
substituted as literals, gated by role. Query tables are named
`q_<class>` and always carry `object_id`, `tenant`, `status` and
`updated_at` alongside the class's projected columns.

## Retention policies

```json
{ "id": "P01", "title": "Owner personal data", "class": "owner",
  "window_days": 3650, "scope": "pii", "erasure": true }
```

`scope` is `pii` (only versions carrying encrypted personal data) or
`all`. `erasure` permits data-subject erasure under this policy, which
also requires the class to use a subject-scoped key: erasing a person
whose key is shared with others would erase the others.

A prune removes the content of superseded versions past the horizon. It
never touches a live record's current version — retention removes
history, not the present. Ending a record is a status change, which is
a different act with a different name.

## Seed

Optional demonstration content, written once on a fresh register as
ordinary transactions with an ordinary author, so the log says plainly
where it came from. A payload value of `"@name"` resolves to the
identifier of an earlier seed object declared with `"ref": "name"`.
