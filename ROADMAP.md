# Roadmap

What is being worked on, what comes next, and what is only being considered. It
is a statement of direction, not a promise of dates.

Issue and milestone links are the source of truth. This file explains the
*shape* of the work and records the threads that would otherwise live only in
someone's head.

## How the work is organised

seerdb uses **feature milestones, never version milestones**. A milestone
describes what it delivers, not which release it lands in. Version buckets force
unrelated work together and go stale as scope moves.

Releases of the client follow semantic versioning and are cut when there is
something to ship. Larger goals are **gated** instead of scheduled: a gate
milestone holds no issues of its own, and it is reached when every milestone it
names is closed. A milestone does *not* gate when it is blocked on something
outside this project's control, or is deliberately open-ended. Otherwise a goal
becomes hostage to work that may never finish.

## Where the project is

The wire protocol is implemented directly, with no vendor client libraries. The
client is validated live against every supported server, from **Oracle 8i
(8.1.7) through 26ai**; see the support matrix in the [README](README.md).

Done:

- **Protocol coverage** across the whole version range:
  - the pre-10g dialects (8i, 9i), including `DML … RETURNING` there through a
    PL/SQL rewrite;
  - 12c+ framing;
  - the 23ai surface: JSON/OSON, `BOOLEAN`, `VECTOR`, column annotations and
    fast-auth.
- **The native OCI form**, the one a native OCI client speaks: OCI 9.2's to 8i,
  where it is the only form, and to 9i, and OCI 11.2's to 10g and 11g, 11.1
  included. Above 8i it is an experimental opt-in (`oall8=True`), because the
  client has to choose it before the server identifies itself
  ([#799](https://github.com/seerdb/seerdb/issues/799)).
- **One codec for both sides.** Every frame is described once in a wire schema,
  in `seerdb/common`, and compiled into both its encoder and its decoder, so the
  client and the Mirror share one description of the wire.
- **Native network encryption** (ANO), validated against a server that requires
  AES256 + SHA256.
- **Authentication** beyond passwords: Kerberos over the ANO auth service, and
  OAuth2 and OCI IAM tokens.
- **SQLAlchemy support** through the
  [sqlalchemy-seerdb](https://github.com/seerdb/sqlalchemy-seerdb) dialect, with
  its compliance suite green.
- **ws:// and wss:// transport** for browser-side clients.
- **The Mirror** (`seerdb.server`, the `mirror` extra), shipped since 3.1.0. It
  is an Oracle-wire server over PostgreSQL, or a passthrough to a real Oracle.
  - It serves thin clients from 10.2 on, and sqlplus / OCI from 10.2 to 23.26.
    With `--allowed-logon-version 8` it also serves JDBC thin 9.2, sqlplus 9.2
    and 8.1.7, and some other 8.1.7 tools
    ([docs/MIRROR.md](docs/MIRROR.md), *Clients*).
  - It presents as 23ai by default, or as 12.1.
  - python-oracledb's own test suite runs through it.

## Guiding principle: features are not tied to protocol versions

What a session can do should depend on what the **database behind it** can do,
not on the protocol generation the client happens to speak. For example, a
sqlplus that logs in over a 10g-era protocol should be able to use a 23ai or 26ai
feature when the backend has it. The Mirror expresses the result in a form that
client's protocol can carry, as Oracle does for its own older clients: a
`BOOLEAN`, JSON or `VECTOR` column reaches an older client in the form 23ai
gives it
([mirror-features-across-protocol-versions](https://github.com/seerdb/seerdb/milestone/61),
closed).

**In the client, the same principle has a hard limit.** The client is
decoupled from protocol limits, never from what the database can do:

1. **The database lacks the feature: the client refuses, clearly and early.**
   It never emulates one, for example `BOOLEAN` columns on 11g or JSON on a
   server without it. An emulation drifts from the real thing in comparisons,
   NULLs, ordering and errors, and those differences surface in production,
   not at the first call. A clear refusal tells users what their database is.
2. **The database has the feature but the protocol form is missing: the client
   may route it another way, only when the result is exact.** The values, the
   errors and the transaction behaviour must be the server's own. Pre-10g
   `RETURNING` is the model case. 9i and 8i run `RETURNING` inside PL/SQL and
   refuse only the 10g request form, so the client sends the statement as a
   PL/SQL block. If a route can't be exact, the client refuses instead.
3. **Every such route is documented with its limits**, as the README does for
   pre-10g `RETURNING`.

The Mirror's translation for older clients is rule 2 seen from the server side.
The backend really has the feature, and only its form changes.

## The Mirror is generally available

The Mirror went GA in **3.7.0** (2026-12-20,
[#3100](https://github.com/seerdb/seerdb/issues/3100)), when the gate
[mirror-pg-general-availability](https://github.com/seerdb/seerdb/milestone/51)
closed: the security fixes
([mirror-security-hardening](https://github.com/seerdb/seerdb/milestone/52)),
multi-user ([mirror-pg-multi-user](https://github.com/seerdb/seerdb/milestone/53)),
the user guide
([mirror-interface-stability](https://github.com/seerdb/seerdb/milestone/54)),
and a review of the pre-login path the Mirror reads before a client
authenticates, grown since the first security review
([#1687](https://github.com/seerdb/seerdb/issues/1687)) closed.

Semantic versioning now covers what [docs/MIRROR.md](docs/MIRROR.md)
*Stability* promises: the launcher and its config, the defaults, the Python
entry points, the backend protocol, a deployment's data across upgrades, and the
migration profile. Oracle compatibility itself is not part of the promise; it
grows release by release.

**Performance**, beyond the Mirror: the wire-schema decoder costs about a
microsecond and a half per call. A faster decoder is deferred, behind bugs and
features.

## Next

**Thin breadth across versions.** The client speaks each server version's
protocol through the form that version's own thin drivers use, across the whole
8i-to-26ai range. Further gaps are filed as ordinary issues as they turn up.
[post-23ai protocol](https://github.com/seerdb/seerdb/milestone/29) collects wire
features above the 23ai baseline. It is open-ended and does not gate.

**Thick: the native OCI protocol, from both sides.** The client speaks the
native form from 8i to 11g, and the Mirror serves OCI clients down to sqlplus
8.1.7. What remains:

- **Reach the server features that answer only an OCI client**, in the client
  and through the Mirror. Each one is identified from a capture first.
- **The 16-byte O3LOGON variant** that native sqlplus gets from 8i and 9i. The
  client supports only the 8-byte key today.

This stays research-shaped, one capture at a time, until each step is proven.

**Clients the Mirror does not serve.** Each was measured against a real server
first, and each has a decision:

| client | status | why |
|---|---|---|
| exp and imp 8.1.7 ([#2893](https://github.com/seerdb/seerdb/issues/2893)) | parked | they need a character set they know, and exp's own catalog views |
| svrmgrl 8.1.7 ([#2899](https://github.com/seerdb/seerdb/issues/2899)) | parked | Oracle7-era cursor calls at 8i widths |
| JDBC thin 8.1.7 ([#2901](https://github.com/seerdb/seerdb/issues/2901)) | parked | a version-5 PRO reply, with a character set it knows in that reply |
| exp, imp and SQL*Loader 9.2 ([#2902](https://github.com/seerdb/seerdb/issues/2902)) | parked | their binds in the older cursor calls and in a piggybacked OALL8 aren't read yet |
| SQL*Loader's direct path | not planned | direct path load is out of the Mirror's scope; it is refused with ORA-02371, as 9i and later refuse an 8.1.7 loader's |
| clients from before Oracle 7 | rejected | out of scope |

Parked means measured and filed, with nothing scheduled: the issues stay open in
[mirror-pg-known-differences](https://github.com/seerdb/seerdb/milestone/65)
and are taken up when someone needs one of these clients. The features out of
the Mirror's scope by design (Advanced Queuing, SODA, Continuous Query
Notification, XA, external authentication and direct path load) are listed in
[docs/MIRROR.md](docs/MIRROR.md), *Not served*.

## Opportunistic

These move on someone else's schedule, or are not needed for general
availability. They do not gate.

- **Upstreaming** the Mirror's PostgreSQL-side Oracle compatibility into orafce,
  PostgreSQL and others ([upstream](https://github.com/seerdb/seerdb/milestone/40)).
  Every piece that lands upstream is SQL the Mirror stops shipping.
- **Storage fidelity** where PostgreSQL's types are narrower than Oracle's
  ([mirror-pg-storage-fidelity](https://github.com/seerdb/seerdb/milestone/50)).
- **A parsed SQL translator**
  ([mirror-sql-transpiler](https://github.com/seerdb/seerdb/milestone/55)).
  Postponed: general availability ships on the current translator.

## Under consideration

Directions that are *not* commitments. They are recorded here so they are not
lost, and so that promoting one into a milestone is a deliberate act.

- **A Python `sqlplus` equivalent.** An application built *on* the driver rather
  than protocol work: a command interpreter, statement buffer, output
  formatting, substitution and bind variables, `DBMS_OUTPUT`. Not started.
- **Ingress into the Mirror: data migration and a hot standby.** Keeping a
  PostgreSQL-backed Mirror populated from a real Oracle source — a one-shot or
  staged **migration** into it, and a **hot standby** kept in sync with a live
  primary so clients can be cut over. The scope is deliberately **ingress only**:
  data flows *into* the Mirror, never out of it as a source for another Oracle,
  and only the PostgreSQL-backed Mirror is in view. The clean synchronisation
  path is logical change capture or a database-link pull; parsing Data Guard
  redo off the wire would be a reverse-engineering effort of its own, not
  assumed here.
- **A legacy-to-modern Oracle data bridge.** A tool built on the client that
  reads an 8i, 9i or 10g database and writes a current Oracle in one process — a
  move Oracle's own export/import and Data Pump cannot make directly, because
  their version floors force intermediate hops. It would ride entirely on the
  client's reach across the version range; no Mirror and no PostgreSQL are
  involved.
- **Testbed continuity.** The 8i, 9i, 10g and 11.1 servers are validated only on
  local beds. If the thick and legacy work is strategic, those beds need to be
  reproducible, not one-off machines.
- **The protocol description as a deliverable.**
  [docs/PROTOCOL.md](docs/PROTOCOL.md) already serves other implementations.
  Keeping it complete enough to build from is a goal of its own.

## Non-goals

- **Compatibility with proprietary client libraries.** The point is to need
  none.
- **A complete Oracle replacement.** The Mirror serves what its backend can
  express, and where it differs from Oracle the difference is documented rather
  than hidden.
- **Bug-for-bug parity with other drivers.** Where behaviour is ambiguous the
  project follows the widely-used Python driver's thin mode, but deliberate
  differences are kept and documented.
