<!-- SPDX-FileCopyrightText: 2026 Peter Lemenkov <lemenkov@gmail.com> -->
<!-- SPDX-License-Identifier: MIT -->

# The Mirror

> **An initial implementation, a technology preview until general
> availability.** It is not yet for production.
> - **No compatibility promise yet.** It is outside the semantic-versioning
>   promise the client (DB-API 2.0) keeps. Its Python API, its command line and
>   its behaviour may change in any release, a minor or patch one included. Pin
>   an exact seerdb version if you depend on it.
> - **What general availability will promise** is under *Stability* below.
> - **When:** general availability comes when the gating milestones close (the
>   [gate](https://github.com/seerdb/seerdb/milestone/51)).

> **For trusted networks.** Run it on localhost, or behind a firewall or VPN,
> for clients you trust, until the security review closes. *Security* below
> says what is in place and what is still owed.

The Mirror is a server that speaks Oracle's wire protocol. Oracle clients
(python-oracledb, seerdb itself, sqlplus, SeerODBC, anything built on Oracle's
thin or OCI protocol) connect to it as they would to an Oracle database, and it
answers them from a backend:

- **PostgreSQL.** Oracle SQL and PL/SQL are translated to PostgreSQL as they
  arrive, so an Oracle application can run against a PostgreSQL database
  unchanged, and move to native PostgreSQL a statement at a time.
- **A real Oracle database (passthrough).** The Mirror relays every call to an
  Oracle server and returns its answers. It exists for testing and capture:
  run a client's test suite through it, and any failure is a gap in the Mirror's
  protocol handling, not in SQL translation.

Its protocol details are in [PROTOCOL.md](PROTOCOL.md). This guide is about
running one.

## Stability

Until general availability, nothing is promised: anything may change in any
release. From general availability on, the Mirror follows the package's
semantic versioning for what this list promises. A breaking change to any of it
needs a major release, and a rename or removal goes through *Deprecations*
first. Decided in [#1861](https://github.com/seerdb/seerdb/issues/1861).

**Promised:**
- **The launcher, `seerdb-mirror`:** the server and `profile compare` commands,
  with their options (*Options*).
- **The config file:** its `[server]`, `[clients]` and `[backend]` sections and
  their keys, and the `MIRROR_USERS` variable.
- **The defaults:** listening on `127.0.0.1:1521`, encryption `requested`, and
  presenting 23ai. A default that loosens security is a breaking change. One
  that tightens it is not, but the ChangeLog lists it.
- **The Python entry points:** `seerdb.serve()` and `seerdb.Server`.
- **The backend protocol,** so that backends of your own are supported:
  - `Backend`, with its required methods and the optional ones it documents;
  - the types it takes and returns: `BackendFactory`, `Result`, `CursorResult`,
    `ColumnMeta`, `BindVar`, `BackendError`, `UnsupportedFeature`, `Capability`,
    `Credentials` and `credential_lookup`;
  - the value types `BlobValue`, `ClobValue`, `VarcharValue`, `BFile`, `LtzValue`,
    `DateValue`, `BinaryFloatValue`, `BinaryDoubleValue` and `BcDate`.
- **A deployment's data across upgrades:** a database that a released Mirror
  over PostgreSQL set up keeps working when a newer release of the same major
  version connects to it. That covers its accounts, roles, recorded grants,
  invisible columns, object tables and the like. A Mirror older than the
  database refuses its sessions, rather than misread it. Databases from the
  preview releases get no upgrade path: set them up afresh.
- **The migration profile:** a profile file one release records can be read by
  `profile compare` of any later release of the same major version.

**Not promised:**
- **The wire-level names `seerdb.server` also exports:** `PacketStream`,
  `Listener`, the `*Request` classes and the `encode_*` helpers. Neither is
  anything else under `seerdb.server` outside the list above.
- **What the Mirror keeps in PostgreSQL:** the `sys`, `system` and
  `seerdb_auth` schemas, the `sys.ora_*` records and the translation log's
  columns. Only the upgrade promise above covers them.
- **The SQL the Mirror sends PostgreSQL**, its log messages, and
  `seerdb-mirror observe`, a bring-up tool.
- **Oracle compatibility itself.** It grows release by release. A feature this
  guide lists as supported that stops working is a bug, not a broken promise.

## What is supported

### Clients

The Mirror serves any client that speaks Oracle's thin protocol at the field
version of Oracle 10.2 or later, and sqlplus (OCI) from 10.2. At
`--allowed-logon-version 8` it serves JDBC thin 9.2 too, all but a few of its
calls (*Known limits*), sqlplus / OCI 9.2,
and sqlplus 8.1.7 but for its XMLTYPE columns
([#2770](https://github.com/seerdb/seerdb/issues/2770)). What is checked, and how
(measured 2026-10-31):

| client | checked by | result |
|---|---|---|
| python-oracledb (thin) | its own test suite (v26.2.0, 2026-11-29), `tools/run_oracledb_suite.py` | over PostgreSQL: 2471 passed; through a passthrough: 2475 passed |
| seerdb | seerdb's integration suite, in CI on every change | over PostgreSQL: 615 passed when presenting 23ai, 570 when presenting 12.1 |
| sqlplus 10.2 and 23.26 | `tools/sqlplus_survey.py`, compared with sqlplus against Oracle directly | the subset sqlplus uses for real database work |
| JDBC thin 11.2 (ojdbc6 11.2.0.3) | hand-run Java programs over PostgreSQL, compared with the same programs against 11.2.0.2 (2026-11-28) | login, DDL and DML, queries, LOB columns (CLOB, NCLOB, BLOB, empty and NULL), temporary LOBs and LOB OUT binds, in the clear and under `--encryption requested` (AES-256 with SHA1, the strongest checksum it offers) |
| JDBC thin 9.2 (ojdbc14), at `--allowed-logon-version 8` | hand-run Java programs over PostgreSQL and through a passthrough over 23ai, compared with the same programs against 11.2.0.2 (2026-11-29, 2026-11-30; LONG, LONG RAW and ROWID over PostgreSQL and through a passthrough over 11.2.0.2, 2026-12-07) | login, DDL, DML and its row counts, queries of NUMBER, VARCHAR2, CHAR, DATE, TIMESTAMP and RAW columns, NULLs, binds of those types, batches, PL/SQL blocks with IN, OUT and IN OUT binds, CLOB, NCLOB and BLOB columns read through `getClob` / `getBlob`, NULL LOB binds, LONG and LONG RAW columns and binds streamed through `setCharacterStream` / `setBinaryStream`, ROWID columns and a ROWID bound back, commit and rollback, errors; not yet LOBs bound with a value, LOB writes, or other types |
| sqlplus 9.2, at `--allowed-logon-version 8` | sqlplus on the 9i VM over PostgreSQL and through a passthrough over 23ai, compared with the same script against 11.2.0.2 (2026-11-30) | login and a wrong password; queries, a CLOB column, DDL, DESCRIBE, DML, VARIABLE binds, a PL/SQL block with an OUT bind and PRINT, commit, errors; its own startup queries; the same output as against 11.2.0.2 |
| sqlplus 8.1.7, at `--allowed-logon-version 8` | sqlplus on the 8i VM over PostgreSQL, compared with the same script against 11.2.0.2 (2026-11-30) | login and a wrong password; its startup queries; queries, a CLOB column, DDL, DESCRIBE, DML, VARIABLE binds, a PL/SQL block with an OUT bind and PRINT, COMMIT and errors; the same output as against 11.2.0.2 |
| the Oracle ODBC driver 8.1.7, at `--allowed-logon-version 8` and `--pre10g-case-insensitive-passwords` | a VBScript program through ADO on the 8i VM, over PostgreSQL (2026-12-01) | login; queries of NUMBER, VARCHAR2 and DATE columns with NULLs; an INSERT; a query with a bound parameter |
| SQL*Loader 8.1.7, at `--allowed-logon-version 8` and `--oci8i-charset UTF8` | a conventional-path load on the 8i VM over PostgreSQL, compared with the same load against 9.2.0.4, as 11.2.0.2 stops it (2026-12-01) | its array INSERT, a row of binds per iteration, NULLs among them; a row that fails, counted and rejected, and the rows after it sent again; the same counts as against 9.2.0.4; its direct path refused with ORA-02371, as 9.2.0.4 refuses it |

- **Excluded from python-oracledb's run:** some feature areas aren't served at
  all (*Not served* below), so their test files are left out. Over PostgreSQL,
  a few tests are also deselected because PostgreSQL itself can't do what they
  check (*Known limits*).
- **Skips in seerdb's suite:** tests for features the presented release lacks,
  and for features only a real Oracle has, are skipped. That's why the 12.1 run
  passes fewer.

### Releases it presents

- **Over PostgreSQL:** the Mirror presents Oracle 23ai, or 12.1 with
  `--presents 12.1`. Clients see that release's version banner, error codes and
  dictionary.
- **As a passthrough:** it presents what its upstream speaks.

### Protocol features

- **Login:** O5LOGON with the accounts the Mirror holds. It supports password
  changes at login and with `ALTER USER`, proxy logins (`CONNECT THROUGH`), and
  lockout after repeated failures (*Accounts*).
- **Encryption:** TLS 1.2 and later (TCPS), with client certificates if you
  require them, and native network encryption (ANO) with AES and SHA-2
  checksums (*Encryption*).
- **Calls:**
  - queries, DML, DDL and PL/SQL, with binds of every scalar type;
  - array DML with batch errors;
  - LOBs, read and written;
  - REF CURSORs and implicit results (`DBMS_SQL.RETURN_RESULT`), which a
    client below 12.1 is refused, as 23ai refuses it (*Newer types for older
    clients*);
  - scrollable cursors;
  - `DBMS_OUTPUT`;
  - object and collection binds and fetches;
  - a client's break, from its `cancel()` or a call timeout: a backend with a
    `cancel` hook, as the PostgreSQL one has, stops the call as it runs, and
    the client gets ORA-01013, as from Oracle. Over TCPS the Mirror can't read
    the break before the call is done, so there only a client that hangs up
    stops the call
    ([#2717](https://github.com/seerdb/seerdb/issues/2717)).
- **Transactions:** commit and rollback, savepoints, sessionless transactions
  (within one Mirror process), and transaction priority as session state.
- **Pooled (DRCP) connections:** a client asking for a pooled server
  (`(SERVER=POOLED)`, `server_type='pooled'`) is served by its own session, as
  by a DRCP pool that always hands back the same server. A pool's session
  release keeps the session, and is not answered, as a real server answers
  none ([#2559](https://github.com/seerdb/seerdb/issues/2559)).
- **Two seerdb extensions:** a WebSocket listener for browser clients, and a
  JSON query endpoint (*The WebSocket listener*).

### Newer types for older clients

A client whose protocol predates a type gets the form 23ai sends that client
([#2395](https://github.com/seerdb/seerdb/issues/2395)):

| type | below 23ai | from |
|---|---|---|
| `BOOLEAN` | a `NUMBER` 1 or 0, NULL staying NULL | field version 17 (23.1) for a thin client; for sqlplus, the version its own capabilities name |
| JSON | a `BLOB` holding the document as text, as 23ai writes it | field version 14 (20.1), by the same rule |
| `VECTOR` | a `CLOB` holding the vector as text, as 23ai writes it: `[1.0E+000,2.0E+000]`, a sparse vector written out dense | field version 7 (12.1), by the same rule |

- **sqlplus:** sqlplus 11.2 shows such a column exactly as it does against
  23ai. `DESCRIBE` still names a `BOOLEAN` column `BOOLEAN`. sqlplus 10.2
  can't display a `BLOB` at all, and the JSON column is no exception.
- **sqlplus 23.26 and the native types:** sqlplus 23.26 reads a JSON column as
  21c serves it, with the image in the row, not read as a LOB. 21c logs
  sqlplus 23.26 in as the Mirror does, which 23ai doesn't. No Oracle release
  before 23ai has `VECTOR`, so at that dialect it has no reference. It goes
  out in JSON's form, which is the Mirror's choice.
- **JSON text:** it is compact, and numbers are plain decimals (`1.0` is `1`).
  The keys come in the order the backend keeps them. Over PostgreSQL that is
  `jsonb`'s order, not the document's (*Deliberate differences from Oracle*).
- **The 10.2 band:** 23ai refuses clients at 10.2 outright, so there is no
  Oracle reference there. The Mirror gives them the 11.2 forms. That is its
  own choice, not Oracle behaviour.
- **Binds:** an older client binds a `NUMBER` into a `BOOLEAN` column, and the
  Mirror stores it as 23ai does: nonzero is true.
- **Implicit results:** a client below 12.1 can't take one. As on 23ai,
  `DBMS_SQL.RETURN_RESULT` raises ORA-29481 where it's called. Uncaught, the
  error fails the block. A handler can catch it, and the block then runs on
  without the result. The ORA-06512 lines that locate the error inside
  `SYS.DBMS_SQL` on 23ai don't follow it. Over PostgreSQL, catching any
  exception also undoes what the block did before it
  ([#2428](https://github.com/seerdb/seerdb/issues/2428)).
- **Passthrough:** a passthrough opens each upstream session at its own
  client's version, so the upstream answers that client as it would directly.
  It maps the 23ai types and refuses implicit results below 12.1 with its own
  ORA-29481. The one exception is a client below 11.2, which 23ai doesn't
  serve: its session goes upstream at 11.2 instead. For that band the
  passthrough works as a protocol proxy, and the client gets the 11.2 forms,
  as it does over PostgreSQL
  ([#2430](https://github.com/seerdb/seerdb/issues/2430)).

### SQL and PL/SQL over PostgreSQL

Oracle SQL and PL/SQL are translated as they arrive, with
[orafce](https://github.com/orafce/orafce) supplying Oracle's built-in
functions. This covers:

- **Tables, views, sequences, indexes and constraints,** with Oracle's DDL,
  and the dictionary views clients read (`USER_*`, `ALL_*`, `DBA_*`, `V$` views
  that clients query).
- **Data types:**
  - `NUMBER`, the character types, `DATE`, `TIMESTAMP` with and without time
    zone, `INTERVAL`, `RAW`;
  - `CLOB`, `BLOB`, `BFILE`;
  - 23ai's `BOOLEAN`, JSON, and `VECTOR` (with pgvector);
  - `XMLTYPE`;
  - SQL domains and column annotations.
- **PL/SQL:** anonymous blocks, procedures, functions, packages and triggers,
  with definer's and invoker's rights (`AUTHID`).
- **Object types:** objects, VARRAYs, nested tables, and object tables with
  `REF` and `DEREF`.
- **Other features:**
  - `ROWID`, and `UROWID` for index-organized tables;
  - identity columns (`GENERATED ALWAYS | BY DEFAULT [ON NULL] AS IDENTITY`),
    on `NUMBER` or an integer type, whose values are a 64-bit sequence's;
  - invisible columns;
  - editions, by name;
  - DIRECTORY objects.
- **Users and privileges:** `CREATE` / `ALTER` / `DROP USER`, and object and
  column grants. PostgreSQL enforces them when each user runs as a role of its
  own (*Per-user roles*).
- **Native PostgreSQL:** as an operator opt-in, a statement can bypass
  translation and run as PostgreSQL (*Native PostgreSQL*).

Each area has limits, listed under *Known limits*.

### Deliberate differences from Oracle

In a few places the Mirror over PostgreSQL differs from Oracle on purpose: it
accepts slightly wider input, or gives a well-defined result where Oracle's
follows no rule. This is a choice, not a gap: reproducing Oracle's behaviour
would cost far more than anyone gains from it.

- **JSON duplicate keys.** A document with a repeated key, such as
  `{"a": 1, "a": 2}`, is accepted and the last value is kept: `{"a":2}`. That's
  what Python's `json`, JavaScript's `JSON.parse` and PostgreSQL's `jsonb` do,
  and Oracle's own `IS JSON` accepts such a document unless given
  `WITH UNIQUE KEYS`. 23ai's JSON type refuses it with ORA-40473. JSON leaves
  duplicates undefined, and some parsers keep the first value or refuse. An
  application that checks a document before storing it should check it with a
  parser that sees what the Mirror stores: in Python, `object_pairs_hook` sees
  every pair. The Mirror keeps the last value on every path: a literal, a bind,
  any other text value stored into a JSON column, and `JSON('...')`.
  `IS JSON WITH UNIQUE KEYS` still answers as Oracle's does
  ([#2421](https://github.com/seerdb/seerdb/issues/2421)).
- **`strict` JSON paths.** 23ai refuses a path that starts with `strict` as a
  syntax error (ORA-40442) and takes `lax`, its default. PostgreSQL's jsonpath
  has both modes, and the Mirror passes either through. In `JSON_EXISTS`, a
  strict path's structural error is the ON ERROR answer, as a lax path's
  errors are ([#2679](https://github.com/seerdb/seerdb/issues/2679)).
- **JSON path methods past Oracle's.** From PostgreSQL 19, a path may use
  `ltrim()`, `rtrim()`, `btrim()`, `initcap()`, `replace()` and
  `split_part()`, which 23ai refuses with ORA-40442. Oracle's `upper()` and
  `lower()` answer as 23ai's do
  ([#2742](https://github.com/seerdb/seerdb/issues/2742)).
- **JSON key order.** JSON objects are unordered, and two documents that differ
  only in key order are equal, by `JSON_EQUAL` on Oracle and by `=` here. A
  JSON column is stored as PostgreSQL's `jsonb`, which keeps its keys in its
  own order: `{"b":2,"a":1}` reads back as `{"a":1,"b":2}`. 23ai keeps the order
  the keys were written in. The difference shows only where a document's text is
  compared or shown
  ([#2421](https://github.com/seerdb/seerdb/issues/2421)).
- **MOD and REMAINDER of a BINARY_FLOAT / BINARY_DOUBLE at the extremes.** The
  Mirror computes the exact IEEE `fmod` and `remainder` of the two values, as
  Oracle does wherever their quotient is below 2^53 and they lie in NUMBER's
  range: `MOD(TO_BINARY_FLOAT(5.1), 0.3)` is the BINARY_FLOAT `0.2999997` on
  both. Past that, 23ai's results follow no rule an application could rely on.
  `MOD(2^200, 7)` is 2, where the exact remainder is 4. `MOD(1e126, 7)` raises
  ORA-01426, but `MOD(-1e126, 7)` is -4. A dividend near 1e-130 may give NaN.
  The Mirror gives the exact result in each case. A zero result is +0 on both,
  and from 18c `MOD(x, 0)` is `x`
  ([#2572](https://github.com/seerdb/seerdb/issues/2572)).
- **`AT TIME ZONE`.** `x AT TIME ZONE z` and `x AT LOCAL` give a TIMESTAMP
  WITH TIME ZONE at the zone's offset, as on Oracle. A TIMESTAMP operand is
  read in the session's zone first, as 18c and later read it; 11g reads it at
  `z` itself. The Mirror also takes two forms Oracle refuses: a chain without
  parentheses, `x AT TIME ZONE 'a' AT TIME ZONE 'b'` (ORA-00907), and a DATE
  operand, which is read as a TIMESTAMP (ORA-30084). The zone's region is not
  kept: `TZR` shows its offset
  ([#2628](https://github.com/seerdb/seerdb/issues/2628)).
- **Dates before 1582-10-15.** Oracle's DATE follows the Julian calendar
  before 1582-10-15 and the Gregorian from then on, and so does the Mirror's
  DATE arithmetic: `DATE '1582-10-15' - DATE '1582-10-04'` is 1, and a DATE
  literal or `TO_DATE` of a day in the gap is 1582-10-15. PostgreSQL stores
  dates in the Gregorian calendar, so February 29 of 100, 200, ... 1500, a
  Julian leap day, cannot be stored: a result that would be one is refused. A
  DATE *bind* in the gap is kept as sent; Oracle keeps it too, then counts
  from it inconsistently. A BC date is counted by its astronomical year, as
  23ai counts it across the missing year 0, except that 23ai's -4712 has no
  February 29. TO_CHAR's day-counting elements (`J`, `D`, `DY`, `DAY`, `DDD`,
  `WW`, `IW` and the ISO year), TO_DATE's `J`, TRUNC and ROUND to a week, and
  NEXT_DAY count Oracle's days too. They cost more on those dates: TO_CHAR
  with one of the elements takes about 13 µs a row there, against 0.3 µs on a
  later date. TRUNC or ROUND of a date in AD 1's first week to a week, which
  would land in the year before AD 1, is refused; 23ai returns a day late in
  AD 1. For 1582-12-31, 23ai gives ISO week 53 of 1582, where the Mirror
  counts week 1 of 1583. TIMESTAMP − TIMESTAMP and TIMESTAMP or DATE ±
  INTERVAL count Oracle's days too, at about 2 to 5 µs a row on those dates;
  a later date costs what it did. An interval's months go on the label, so
  1500-01-29 plus a month, a Julian February 29, is refused. A result in the
  year 0 is refused as a DATE's is: 23ai counts 367 days from -0001-12-31 to
  0001-01-01, yet adds one day to the first to reach the second, and 11g
  reaches a year 0. TIMESTAMP WITH TIME ZONE and WITH LOCAL TIME ZONE values
  plus or minus an interval, and their differences, count Oracle's days too: a
  WITH TIME ZONE value's in UTC, a WITH LOCAL TIME ZONE value's interval in
  the session's zone. Months that land in the gap, `TIMESTAMP '1582-09-10
  12:00:00' + INTERVAL '1' MONTH`, end the month short at 09-30. 23ai keeps
  1582-10-10 and counts from it as the Julian day after 10-09, and its DATE
  of the same prints as `0000-00-00`. A WITH TIME ZONE value whose offset
  puts its UTC time on the other side of 1582-10-15 from its wall clock is
  shown by that wall clock, by TO_CHAR, `||` and a CAST to TIMESTAMP or DATE.
  Its UTC time is a known difference (*Known limits*).
- **The digits of NUMBER math functions.** `SQRT`, `EXP`, `LN`, `LOG`,
  `POWER`, the trigonometric and the hyperbolic functions of a NUMBER return a
  NUMBER, as Oracle's do, with about 17 significant digits. Oracle's have 38 to
  40, of which its last one or two are not always correct. `SQRT(2)` is
  `1.414213562373095` here and `1.41421356237309504880168872420969807857` on
  23ai. Matching Oracle's digits would make each call 30 to 150 times slower
  than it is now
  ([#2585](https://github.com/seerdb/seerdb/issues/2585)).
- **A NUMBER past BINARY_FLOAT's range in BINARY_FLOAT arithmetic.** BINARY_FLOAT
  and BINARY_DOUBLE arithmetic follows IEEE 754 as Oracle's does. A division by
  zero is an infinity or NaN, a BINARY_FLOAT that overflows is an infinity, and
  a result too small for its type is 0. The exception is a NUMBER operand
  beyond about 3.4e38, as in `TO_BINARY_FLOAT(1) * 1e39`: Oracle converts it to
  an infinity, and the Mirror raises ORA-01426 as it converts. Converting it
  safely would stop PostgreSQL from inlining the operators, which made
  `real / 2` ninety times slower
  ([#2571](https://github.com/seerdb/seerdb/issues/2571)).
- **DUMP of an expression.** `DUMP` reports Oracle's type number and stored
  bytes, in each of its formats and byte ranges. Oracle dumps a column in its
  stored form and an expression in its in-memory form, which PostgreSQL cannot
  tell apart, so the Mirror dumps every value as a column of its type would be.
  On 23ai, `DUMP(TRUNC(d))` is `Typ=13 Len=8`, a string literal `Typ=96`, and
  `SYSDATE - SYSDATE` `Typ=14`. The Mirror gives `Typ=12 Len=7`, `Typ=1` and
  `Typ=2`. An NVARCHAR2 dumps its UTF-8 bytes, where Oracle shows AL16UTF16. A
  DATE bind dumps as a TIMESTAMP, `Typ=180`
  ([#2568](https://github.com/seerdb/seerdb/issues/2568)).

### Not served

These are out of the Mirror's scope, by design:
- Advanced Queuing and SODA;
- Continuous Query Notification;
- two-phase commit (XA);
- external (OS) authentication;
- direct path load.

## Installing

```sh
pip install "seerdb[mirror]"
```

The `mirror` extra adds psycopg 3.2 or later, which the PostgreSQL backend uses.
The passthrough needs nothing beyond seerdb. A plain `pip install seerdb` stays
client-only in its dependencies, and `import seerdb` never loads the Mirror.

## Starting one

`seerdb-mirror` (or `python -m seerdb.server`, the same program) starts a
Mirror in the foreground:

```sh
# Over PostgreSQL
MIRROR_USERS='scott:tiger' seerdb-mirror postgres 'host=db dbname=app user=mirror password=...'

# As a passthrough to a real Oracle
MIRROR_USERS='scott:tiger' seerdb-mirror passthrough oracle.example.com:1521/FREEPDB1
```

Then point a client at it:

```python
import oracledb
conn = oracledb.connect(user='scott', password='tiger', dsn='127.0.0.1:1521/app')
```

The Mirror answers to the service names a listener in front of that database
would. Over PostgreSQL that is the database's name (`app` above); as a
passthrough, the upstream's service (`FREEPDB1`). Names compare whatever their
case, and `--service` adds more. A client naming any other service is refused
with ORA-12514, as by a listener. An `INSTANCE_NAME` is checked as well: over
PostgreSQL the instance is the database's name, the one the login reports,
and anything else is refused with ORA-12521. A passthrough hands the instance
to its upstream, whose own listener decides.

### Options

| option | default | meaning |
|---|---|---|
| `--host` | `127.0.0.1` | listen address, IPv4 or IPv6 (`::1`); give `0.0.0.0` (IPv4) or `::` (IPv4 and IPv6 on one socket) to accept other hosts |
| `--port` | `1521` | listen port |
| `--encryption` | `requested` | native network encryption (ANO): `requested` encrypts whenever the client offers AES, `required` refuses a client that doesn't, `accepted` never encrypts |
| `--log-level` | `INFO` | `DEBUG`, `INFO`, `WARNING` or `ERROR` |
| `--tls-cert` | | serve TCPS: the server's certificate chain, PEM (see *Encryption*) |
| `--tls-key` | | that certificate's private key, PEM |
| `--tls-ca` | | require client certificates issued by this CA, PEM |
| `--profile FILE` | | record per-statement statistics to FILE (see *Migration profile*) |
| `--max-sessions` | no limit | serve at most this many connections at once; one more is closed as it arrives (see *Resource limits*) |
| `--failed-login-attempts` | `10` | lock a user name after this many failed logins in a row; `0` never locks (see *Accounts*) |
| `--allowed-logon-version` | `10` | the oldest client release whose login is taken, as Oracle's `SQLNET.ALLOWED_LOGON_VERSION_SERVER`: `10`, or `8` to also take the DES-based O3LOGON of JDBC thin 9.2 (see *Security* and *Known limits*) |
| `--pre10g-case-insensitive-passwords` | off | with `--allowed-logon-version 8`, compare a pre-10g client's password without case, as Oracle's `SEC_CASE_SENSITIVE_LOGON = FALSE` does, for the ODBC driver 8.1.7, which upper-cases it (see *Security*) |
| `--oci8i-charset` | `AL32UTF8` | with `--allowed-logon-version 8`, the database character set an OCI 8.1.7 client is told in its describes and LOB locators: `AL32UTF8`, as 11.2.0.2 says, or `UTF8`, which SQL*Loader and exp 8.1.7 need (see *Known limits*) |
| `--service NAME` | the backend's own | a service name served besides the database's or the upstream's; repeatable (see *Starting one*) |
| `--ws-port` | | also serve the seerdb WebSocket transport on this port (see *The WebSocket listener*) |
| `--ws-origin` | | a browser origin the WebSocket listeners admit; repeatable |
| `--query-ws-port` | | also serve the JSON query endpoint on this port (see *The JSON query endpoint*) |
| `--config FILE` | | an INI file with the same options (below) |

For `postgres`:

| option | default | meaning |
|---|---|---|
| `CONNINFO` | | a libpq connection string for the backing database |
| `--presents` | `23ai` | the Oracle release the Mirror presents: `23ai` or `12.1` |
| `--auth-conninfo` | | keep the accounts in the database, connecting as this role (see *Accounts*) |
| `--translation-report` | off | record each statement's translation in `sys.ora_translation_log` |
| `--native-sql` | off | let clients run native PostgreSQL SQL (see *Native PostgreSQL*) |
| `--per-user-roles` | off | run each user's sessions as a PostgreSQL role of its own (see *Per-user roles*) |

For `passthrough`:

| option | default | meaning |
|---|---|---|
| `UPSTREAM` | | `host:port/service` of the Oracle database |
| `--field-version` | probed | the protocol field version to present; by default the Mirror logs in to the upstream once at start-up, with the first configured account, and presents what it negotiates |
| `--auth-conninfo` | | keep the accounts in a PostgreSQL database, connecting as this role (see *Passthrough*) |

`seerdb-mirror observe` runs a bring-up tool instead: it accepts a client and
logs every packet the client sends, in hex. It answers nothing.

`seerdb-mirror profile compare` compares two migration profiles; it starts no
server (see *Comparing two profiles*).

The command line wins over the config file, and the file over the defaults.

### The config file

```ini
[server]
host = 127.0.0.1
port = 1521
encryption = requested
log_level = INFO
; tls_cert = /etc/mirror/server.pem
; tls_key = /etc/mirror/server.key
; tls_ca = /etc/mirror/clients-ca.pem
; profile = /var/lib/mirror/profile.json
; max_sessions = 200
; failed_login_attempts = 10
; allowed_logon_version = 10
; pre10g_case_insensitive_passwords = no
; oci8i_charset = AL32UTF8
; ws_port = 1531
; ws_origins = https://app.example.com, https://admin.example.com
; query_ws_port = 1532
; services = XE, ORCL

[clients]
SCOTT = tiger

[backend]
type = postgres
conninfo = host=db dbname=app user=mirror password=...
presents = 23ai
; auth_conninfo = host=db dbname=app user=mirror_auth password=...
; translation_report = no
; native_sql = no
; per_user_roles = no

; For a passthrough instead:
; type = passthrough
; upstream = oracle.example.com:1521/FREEPDB1
; field_version = 24
```

```sh
seerdb-mirror --config mirror.ini
```

The file holds passwords, so keep it readable only by the account that runs
the Mirror.

### Deprecations

From general availability on, the launcher's options and the config file's keys
change only this way:

- **A renamed or removed option keeps working** for at least one minor release.
  A renamed one acts as its replacement. Where both spellings are given, the new
  one wins.
- **Each use is logged at start-up** as a warning that names the replacement and
  the release that removes the old spelling, for example: `--old is deprecated:
  use --new instead; it will be removed in seerdb 4.2.0`.
- **The ChangeLog lists every deprecation.**

Nothing is deprecated yet. What general availability promises is under
*Stability*. Until then the Mirror is a technology preview, and anything may
change in any release.

### Accounts

Oracle's login (O5LOGON) is mutual: the server proves it knows the password as
the client does. So the Mirror has to hold each account's password, not just a
hash of it. It serves exactly the accounts it is given, from:

- the config file's `[clients]` section;
- `MIRROR_USERS`, a comma-separated list of `user:password` pairs;
- for the PostgreSQL backend with `--auth-conninfo`, a `seerdb_auth.accounts`
  table in the database (below).

Names fold to upper case, as Oracle's do. There is no default account, and a
Mirror with no accounts refuses to start. Passwords are never taken from the
command line, where other local users could read them.

Without `--auth-conninfo`, the accounts live in the Mirror process. A password
changed by a client, or a user created with `CREATE USER`, lasts until the
Mirror stops. With it, they live in the database and persist. That table
belongs to the auth role; the role the sessions run as must not be able to read
it, so it must be a different role, not a superuser, and not the table's owner.

**Failed logins.** As Oracle's default profile does, the Mirror counts failed
logins per user name:
- Each failure's reply is delayed, the longer the more failures in a row.
- After 10 in a row (`--failed-login-attempts`), the name is locked, and a login
  gets ORA-28000 until an administrator runs `ALTER USER name ACCOUNT UNLOCK`, or
  the Mirror restarts.
- A name that is no account's is counted, challenged and refused just as an
  account's is, so the answers don't tell which accounts exist.

**Proxy logins.** A login as `user[target]` opens a session as `target`, with
`user` as its proxy, only where `target` allowed it:
`ALTER USER target GRANT CONNECT THROUGH user`. `REVOKE CONNECT THROUGH` takes
that away, and `PROXY_USERS` lists the grants. Any other proxy login is refused
with ORA-01017, as Oracle refuses it. The PostgreSQL backend keeps the grants
in its dictionary; the passthrough leaves the decision to its upstream.

### Encryption

**TLS (TCPS).** Given a certificate, the Mirror serves TCPS: every connection is
TLS from its first byte, as an Oracle TCPS listener's is, and the Oracle
protocol runs inside it.

```sh
seerdb-mirror --port 2484 --tls-cert server.pem --tls-key server.key postgres '...'
```

- **Versions.** TLS 1.2 and later.
- **Client certificates.** With `--tls-ca`, a client must present a
  certificate that CA issued (mutual TLS, as an Oracle wallet provides).
- **The certificate itself.** Clients check its DN or host name against what
  they expect (`ssl_server_cert_dn`, `ssl_server_dn_match`). Recent Python
  clients, python-oracledb's thin mode among them, also refuse a certificate
  without the standard extensions (such as an Authority Key Identifier), so
  issue it from a proper CA.
- **Mixing transports.** A listener serves either TCP or TCPS. Run two Mirrors
  to offer both.

TLS is the way to protect a Mirror that listens beyond localhost: unlike ANO, it
authenticates the server.

**Native network encryption (ANO).** AES-128, -192 or -256 with a SHA-2
checksum, for thin clients (seerdb, python-oracledb). By default
(`requested`) the Mirror encrypts whenever such a client offers ANO, and serves a
client that doesn't in plaintext. Give `--encryption required` to refuse any
client that does not encrypt, or `accepted` to never encrypt (a client that
requires encryption is then refused). seerdb's client offers ANO by default. The
Mirror does **not** implement native encryption for sqlplus or other thick-OCI
clients: it answers their negotiation with the null algorithm, so they always run
in the clear — and so are refused under `--encryption required`. For those
clients use TLS (`--tls-cert`) instead. ANO's key exchange does not authenticate
the server either, so it does not protect against a man in the middle; use TLS
for that.

### The WebSocket listener (a seerdb extension)

`--ws-port PORT` serves the **seerdb WebSocket transport** (a seerdb extension,
not Oracle) beside the TCP/TCPS listener: seerdb clients connect with a
`ws://host:PORT/service` DSN (`wss://` when `--tls-cert` is given), carrying TNS
in WebSocket binary messages. With the passthrough backend this makes the Mirror
an **auditing gateway** for browser clients — their traffic reaches a real
Oracle through code that understands it, so logging and policy apply, unlike a
protocol-blind bridge. No Oracle client speaks it; it needs the `ws` extra
(`pip install "seerdb[ws]"`).

`--ws-origin ORIGIN` (repeatable; or `ws_origins` in the config) is the browser
`Origin` allow-list, enforced at the WebSocket handshake. With none given, any
origin may connect — not recommended.

> **A browser-facing endpoint is outside the Mirror's stated threat model**
> (behind a firewall or VPN). This listener enforces the origin allow-list,
> authenticates before any backend work, and honours `--max-sessions`, but the
> full security review (the
> [mirror-security-hardening](https://github.com/seerdb/seerdb/milestone/52)
> milestone) is still owed: treat it as a technology preview, and put it behind
> an allow-list and TLS.

#### The JSON query endpoint

`--query-ws-port PORT` serves a thin **JSON-over-WebSocket query endpoint**
beside the listeners above (a seerdb extension, MVP). Instead of raw TNS, a
browser or Node tool exchanges JSON **text** frames — no TNS codec needed — and
the Mirror drives the same backend one layer above TNS:

```jsonc
-> {"type":"login","user":"PYO","password":"pyo123"}   <- {"type":"login_ok"}
-> {"type":"query","id":1,"sql":"select id,name from t where id > :1","binds":[100]}
<- {"type":"result","id":1,
    "columns":[{"name":"ID","type":"NUMBER"},{"name":"NAME","type":"VARCHAR2"}],
    "rows":[[101,"ada"]],"rowcount":1}
-> {"type":"commit"} | {"type":"rollback"}             <- {"type":"ok"}
<- {"type":"error","id":1,"code":"UNSUPPORTED","message":"..."}
```

One statement in flight at a time; binds are a positional JSON list of scalars.
`NUMBER` is serialized as a string (to keep precision), dates as ISO-8601, and
`RAW`/`BLOB` as base64. It is `wss` when `--tls-cert` is set (else `ws`), and
shares `--ws-origin` and `--max-sessions` with the raw-TNS listener. Auth takes
the account password in the login frame, so it relies on the `wss` TLS — the
same operator-controlled threat model and milestone-52 caveat above apply.
Otherwise a login here is a TNS login's: failed logins count toward the same
lock (*Failed logins*), a client has 60 seconds to log in, and in per-user mode
the session is the user's own role. Until it has logged in, a client may send
only messages of up to 1 MiB, on this listener and the raw-TNS one alike.
Richer typing, LOBs, named binds and streaming are deliberately out of this MVP.

## Mirror over PostgreSQL

### Choosing a mode

| | single-role (the default) | per-user roles (`--per-user-roles`) |
|---|---|---|
| PostgreSQL role of a session | the connection string's, shared by every account | the user's own, one per Mirror user |
| who sees whose objects | everyone everything, by naming the schema | as `GRANT` allows, enforced by PostgreSQL |
| who may manage accounts, directories, editions | every account | the configured accounts only |
| needs | PostgreSQL with orafce | PostgreSQL 16+, a `CREATEROLE` connection role, `--auth-conninfo` |
| fits | one application, or users who trust each other | users who must not see each other's data |

Both modes translate the same SQL and PL/SQL; only who may do what differs.

### A deployment, step by step

1. **A database** with orafce, and pgvector if the application uses `VECTOR`
   (*What the database needs*).
2. **The connection role:** the Mirror's own, owning that database, not a
   superuser (*Which role to connect as*). Give it `CREATEROLE` for per-user
   roles.
3. **The auth role**, for `--auth-conninfo`: where the accounts are kept, in a
   schema the connection role cannot read (*Accounts*). It may be the
   connection role in per-user mode, where no session runs as it.
4. **The accounts:** the administrators in the config file's `[clients]`. The
   other users are made with `CREATE USER` through the Mirror.
5. **TLS:** a certificate from a proper CA (`--tls-cert`, `--tls-key`),
   because the Mirror listens beyond localhost. Add `--encryption required` if
   no plaintext client may connect at all.
6. **The listen address:** a trusted network only, until the security review
   closes (*Security*).
7. **The config file,** readable by the account that runs the Mirror only, and
   the Mirror run under a service manager that restarts it.
8. **Limits** on the PostgreSQL side (*Resource limits*).

### What the database needs

- **PostgreSQL 16 or later**, tested on 18, and on 19 without gating. What an
  older one lacks is listed under *By PostgreSQL version* below.
- **[orafce](https://github.com/orafce/orafce)** 4.17 or later, which supplies
  Oracle's built-in functions (`NVL`, `DECODE`, `TO_CHAR`, `ADD_MONTHS`, ...)
  and `UTL_RAW`. It is a requirement: without it, much ordinary Oracle SQL
  fails, and an older one is refused. The Mirror runs
  `CREATE EXTENSION IF NOT EXISTS orafce` when it connects; if its role may not
  create extensions, have an administrator create it in the database first.
  Two things need the Mirror's role to be allowed to create in orafce's
  schema (`GRANT CREATE ON SCHEMA utl_raw TO` the role): `UTL_RAW` taking a
  character argument as hex, as Oracle does, and the `UTL_RAW` functions
  orafce lacks, which the Mirror adds (`COPIES`, `COMPARE`, `OVERLAY`,
  `REVERSE`, `TRANSLATE`, `TRANSLITERATE`, `XRANGE`, `BIT_COMPLEMENT` and the
  `CAST_FROM_*` / `CAST_TO_*` casts for BINARY_INTEGER, BINARY_FLOAT,
  BINARY_DOUBLE and NUMBER).
- **[pgvector](https://github.com/pgvector/pgvector)**, optional, for Oracle's
  `VECTOR` type. Without it a `VECTOR` column is refused.
- **[plpgsql_check](https://github.com/okbob/plpgsql_check)**, optional, so that
  a PL/SQL procedure or function that names an undeclared variable, an unknown
  column or table, or a call no routine takes is created INVALID with Oracle's
  errors, as Oracle's compiler makes it. Without it such a routine is created
  VALID and fails when it runs. Its creation needs a superuser; the Mirror runs
  `CREATE EXTENSION IF NOT EXISTS plpgsql_check` as it installs its dictionary.
  CI pins v2.10.16. Avoid v2.10.12: it crashes the server on a function that
  fetches from a cursor parameter, and a crash in it restarts every session.

The repository's [`examples/mirror-pg.Dockerfile`](../examples/mirror-pg.Dockerfile)
builds PostgreSQL 19 with all three, as CI uses it.

### By PostgreSQL version

The Mirror runs on PostgreSQL 16 and later. It uses what the newest PostgreSQL
and extensions offer, rather than keeping to what every supported version has.
CI tests the newest version, PostgreSQL 19 (#2652). What an older one lacks is
listed here and not worked around. A non-blocking CI leg on the oldest supported
setup reports what it lacks (#2668). That setup is PostgreSQL 16.14 with orafce
4.17.1, pgvector 0.8.0 and plpgsql_check 2.10.11. Another non-blocking leg runs
PostgreSQL 18.7 with the newest extensions, so what works on the previous major
stays known.

| feature | needs | before that |
|---|---|---|
| A NOT NULL constraint keeps its name: `CONSTRAINT nn NOT NULL`, in `CREATE TABLE` or `ALTER TABLE … MODIFY`, shows as `NN` in `USER_CONSTRAINTS`, and `ALTER TABLE … DROP CONSTRAINT nn` drops it | PostgreSQL 18 | listed under a made-up name (`<oid>_<oid>_<n>_not_null`); `DROP CONSTRAINT` is refused with ORA-00942 |
| A NOT NULL added `[ENABLE] NOVALIDATE` in `ALTER TABLE … MODIFY`: the rows there are not checked, it shows as `ENABLED` / `NOT VALIDATED` and its column as nullable, and `MODIFY CONSTRAINT nn [ENABLE] VALIDATE` checks them (a NULL is ORA-02293) | PostgreSQL 18 | refused with ORA-03001 |
| `MERGE INTO` a view | PostgreSQL 17 | refused: "cannot execute MERGE on relation" |
| `JSON_VALUE`, with `RETURNING`, `ERROR \| NULL \| DEFAULT … ON ERROR \| ON EMPTY` and a path's item methods (`.number()`, `.date()`, …), as 23ai answers it | PostgreSQL 17 | refused with ORA-03001 |
| `JSON_QUERY` as 23ai answers it: VARCHAR2 text in Oracle's compact form for a text input, JSON for a JSON input, `RETURNING`, `WITH [CONDITIONAL \| UNCONDITIONAL] [ARRAY] WRAPPER`, `ERROR \| NULL \| EMPTY [ARRAY \| OBJECT] ON ERROR \| ON EMPTY` | PostgreSQL 17 | `JSON_QUERY(x, path)` alone gives the path's first value as JSON; any clause is refused with ORA-03001 |
| `JSON_TABLE` as 23ai answers it: Oracle's column types, an implied path read as the column is written, no row path, `NESTED [PATH]`, `FOR ORDINALITY`, `EXISTS`, `FORMAT JSON` in Oracle's compact form, a column's and the table's `ON ERROR` / `ON EMPTY`, and invalid JSON as no rows | PostgreSQL 17 | refused with ORA-03001 |
| `RETURNING OLD col` / `NEW col` (23ai) in a DML statement or a PL/SQL block | PostgreSQL 18 | refused with ORA-03001 |
| `ALTER TABLE … DISABLE CONSTRAINT` / `ENABLE CONSTRAINT` of a foreign key, and `MODIFY CONSTRAINT … DISABLE \| ENABLE`: the constraint shows as `DISABLED` / `NOT VALIDATED`, and `ENABLE` checks the rows (an orphan is ORA-02298) | PostgreSQL 18 | refused with ORA-03001 |
| A CHECK created `DISABLE` in `CREATE TABLE` or `ALTER TABLE … ADD`: it shows as `DISABLED` / `NOT VALIDATED` | PostgreSQL 18 | refused with ORA-03001 |
| `IGNORE NULLS` in `LAG`, `LEAD`, `FIRST_VALUE`, `LAST_VALUE` and `NTH_VALUE`, inside the call or behind it | PostgreSQL 19 | refused with ORA-03001; `RESPECT NULLS`, the default, is accepted everywhere |
| The JSON path methods `upper()` and `lower()`, in `JSON_VALUE`, `JSON_QUERY` and `JSON_EXISTS` | PostgreSQL 19 | refused with ORA-40442, as a path 23ai cannot parse is |
| `DISABLE` / `ENABLE` of a CHECK constraint, in either spelling: `ENABLE` checks the rows (a row that breaks it is ORA-02293) | PostgreSQL 19 | refused with ORA-03001 |

### Which role to connect as

**The role in the connection string is the Mirror's security boundary.** Unless
the Mirror runs with `--per-user-roles` (see *Per-user roles*), every account it
serves runs as that one PostgreSQL role, and with
`--native-sql` a client can send native PostgreSQL through the Mirror (below).
So whatever that role may do in PostgreSQL, every Mirror user may do. Give the
Mirror a role of its own:

- **not a superuser**;
- owning the database it serves, or at least its schemas, and nothing outside it;
- without `pg_read_server_files`, `pg_write_server_files` or
  `pg_execute_server_program`, unless you want the features that need them (BFILE
  needs `pg_read_server_files`, and with it every Mirror user can read any file
  that PostgreSQL's server process can).

Some features are better with a superuser and degrade without one:

- **Ordering a `TIMESTAMP WITH TIME ZONE` column.** Its operator classes need a
  superuser. Without them, comparison still works by instant.
- **Storing a `BOOLEAN` into a `NUMBER` column.** That needs a cast between
  built-in types, which needs a superuser. Without it, the assignment is refused.
- **Storing text into a JSON column,** other than a plain literal or bind: a
  `VARCHAR2` or `CLOB` column, a concatenation, `TO_CHAR(...)`, a literal in an
  `INSERT ... SELECT`. Like the `BOOLEAN` case, that needs casts between
  built-in types, so a superuser. Without them, such an assignment is refused.

Prefer the restricted role and accept these.

### One tenant per database

Without `--per-user-roles`, all Mirror accounts share the one PostgreSQL role,
so they share its privileges:

- **Schemas.** Each account gets a schema of its name, and its unqualified names
  resolve there, as an Oracle user's do. But a user can read and change another
  user's tables by naming the schema, whatever was granted. A `GRANT` on a type
  only decides whether another user can look the type up.
- **Accounts.** Any account can manage accounts with `CREATE USER`,
  `ALTER USER` and `DROP USER`, including other users' passwords.

Treat one Mirror over one database as **one tenant**: users who would trust each
other with each other's data. Serve separate tenants from separate Mirrors over
separate databases, each with its own role, or use per-user roles.

### Per-user roles

With `--per-user-roles` (`per_user_roles = yes`), each Mirror user's sessions
run as a PostgreSQL role of its own, so PostgreSQL's own privilege checks keep
users apart, as Oracle's do between schemas. It needs:

- **PostgreSQL 16 or later.** From 16, a role with `CREATEROLE` manages only
  the roles it made.
- **A connection role with `CREATEROLE`.** It installs the dictionary as before,
  and makes and drops the users' roles.
- **`--auth-conninfo`.** Each user's role has a password the Mirror makes up,
  kept with the account. The auth role may be the connection role here, since
  no session runs as it.

**What a user is.** Each user's role is named as its schema: user `SCOTT` logs
in as role `scott`, which owns schema `scott`. The role is made by `CREATE USER`,
or for an account from the config file or `MIRROR_USERS` at its first login. A
proxy login runs as the target's role. PostgreSQL roles belong to the whole
server, not to one database, so two Mirror databases on one PostgreSQL server
can't both have a user of the same name. A `CREATE USER` or a first login whose
role already exists, made by something other than the Mirror, is refused with
ORA-01920.

**Which schemas can be a user's.** A schema with a user's name and no account
counts as that user, as a user made before the Mirror kept accounts is.
- It must be owned by that user's role, or by the connection role.
- It must not be one of these:
  - the installation's: `sys`, `system` and the packages' (`dbms_lob`, ...);
  - `seerdb_auth`;
  - an extension's;
  - PostgreSQL's: `public`, `information_schema` and `pg_*`.

A user is never made or dropped for any other schema, and no role is given one.
- `CREATE USER` of such a name, or a first login under one, is ORA-01920.
- `ALTER USER`, `DROP USER` and a grant are ORA-01918 or ORA-01917.

So don't keep other schemas under the connection role: a user named like one
would take it over at its first login. A database of the Mirror's own is
simplest.

**What a user sees and may do:**
- its own objects, and others' only as PostgreSQL privileges allow; otherwise
  ORA-00942;
- in `ALL_*` views, only what it owns or holds a privilege on;
- routines and types of its own that are private to it: the Mirror takes back
  the EXECUTE and USAGE PostgreSQL grants to PUBLIC on what the role makes;
- its own password changed with `ALTER USER ... IDENTIFIED BY`.

**What it can't hide: source text.** Every user can read the text of every
user's PL/SQL units, triggers and views. PostgreSQL shows any role the source
of every function (`pg_proc.prosrc`) and the definition of every view
(`pg_views`), and the Mirror's own records of the Oracle source are readable
alike. On Oracle, a user sees only the source of what it may run. So don't put
secrets in source: keep them in a table, behind a grant.

**Administrators.** The accounts the operator configures (`[clients]`,
`MIRROR_USERS`) are the administrators. Only they may run a DBA's statements:
- `CREATE USER`, `DROP USER`, and `ALTER USER` on another user;
- `ALTER USER ... GRANT` or `REVOKE CONNECT THROUGH`;
- `CREATE` or `DROP DIRECTORY`, and `CREATE` or `DROP EDITION`;
- `ALTER SYSTEM KILL SESSION`.

A user created with SQL gets ORA-01031 for these, unless it holds the system
privilege the statement needs, or the `DBA` role:

| statement | privilege |
|---|---|
| `CREATE USER` / `DROP USER` | `CREATE USER` / `DROP USER` |
| `ALTER USER` on another user, `CONNECT THROUGH` | `ALTER USER` |
| `CREATE` / `DROP DIRECTORY` | `CREATE ANY DIRECTORY` / `DROP ANY DIRECTORY` |
| `CREATE` / `DROP EDITION` | `CREATE ANY EDITION` / `DROP ANY EDITION` |
| `ALTER SYSTEM KILL SESSION` | `ALTER SYSTEM` |

`GRANT p TO u [WITH ADMIN OPTION]` and `REVOKE p FROM u` give and take them, as
on Oracle:
- **Who may grant or revoke:** an administrator, a `DBA`, or a holder of the
  privilege `WITH ADMIN OPTION`.
- **Revoking doesn't cascade.**
- **Errors:** ORA-01917 for an unknown grantee; ORA-01951 or ORA-01952 for a
  revoke of what wasn't granted.
- **Listing them:** `USER_SYS_PRIVS`, `USER_ROLE_PRIVS`, `SESSION_PRIVS` and
  `SESSION_ROLES` list a user's own and `PUBLIC`'s. `DBA_SYS_PRIVS` and
  `DBA_ROLE_PRIVS` list all.
- **Other privileges and roles:** any other system privilege or role
  (`CREATE SESSION`, `CONNECT`, `RESOURCE`, …) is accepted and does nothing.
- **The administrators themselves:** their right comes from the
  configuration, not a grant, so `SESSION_PRIVS` doesn't list it.

In single-role mode, grants are recorded and listed but enforce nothing.

**The DBA's views.** In per-user mode, `DBA_SYS_PRIVS`, `DBA_ROLE_PRIVS`,
`DBA_DIRECTORIES` and `PROXY_USERS` are for the administrators and the users
granted `DBA`. Other users get an error, as on Oracle.
- **How:** these roles are members of a group, `<connection role>_mirror_dbas`,
  which may read the views.
- **Timing:** `GRANT DBA` and `REVOKE DBA` take effect at once, open sessions
  included.
- **A limit:** an account taken out of the configuration keeps reading the
  views until its role is next repaired or the user is dropped. Its DBA
  statements are refused at once all the same.

The Mirror runs these statements on a connection of the connection role.
`DROP USER` drops the user's role and what it owns, along with the user's
grants, and refuses a user with a session open (ORA-01940), as Oracle does.

**Object grants.** `GRANT` and `REVOKE` on a table, view, sequence, procedure,
function, package or type become PostgreSQL's own, so another user's object
needs a grant, as on Oracle:

| Oracle privilege | on | in PostgreSQL |
|---|---|---|
| `SELECT`, `READ` | table, view | `SELECT` |
| `INSERT`, `UPDATE`, `DELETE`, `REFERENCES` | table, view | the same |
| `SELECT` | sequence | `USAGE, SELECT` |
| `EXECUTE` | procedure, function | `EXECUTE` on every overload |
| `EXECUTE` | package | `USAGE` on its schema, `EXECUTE` on its routines, `USAGE` on its types |
| `EXECUTE` | type | `USAGE` |

- **What is only recorded:** the privileges PostgreSQL has no counterpart
  for (`ALTER`, `INDEX`, `DEBUG`, `FLASHBACK`, …).
- **Schema access:** a grant also gives `USAGE` on the owner's schema, taken
  back once the grantee holds nothing else there from that grantor.
- **`ALL`:** recorded as the privileges the presented release lists for the
  object.
- **`WITH GRANT OPTION`:** a user may pass on a privilege it holds this way.
  `REVOKE` takes away what the grantee passed on, as Oracle's cascade does,
  and takes only what one granted oneself (ORA-01927).
- **Replacing an object:** a grant survives `CREATE OR REPLACE`. A `DROP`
  takes it.
- **Listing grants:** `ALL_TAB_PRIVS`, `USER_TAB_PRIVS` and their `_MADE` and
  `_RECD` forms list them, as 23ai does, in either mode.
- **Errors:** a user with no privilege on another user's table gets ORA-00942.
  With some privilege but not the one used, it gets ORA-41900 when the Mirror
  presents 23ai (`missing INSERT privilege on "A"."T"`), and ORA-01031 when it
  presents 12.1. An `UPDATE` or `DELETE` that may write but not read the
  columns its `WHERE` names lacks `SELECT`, which 23ai names so.
- **ROWID:** an `INSERT`, `UPDATE` or `DELETE` on a table where the user lacks
  `SELECT` reports no ROWID, because PostgreSQL's `RETURNING` needs `SELECT`.
- **Column grants:** `INSERT`, `UPDATE` and `REFERENCES` may be granted on
  columns, `GRANT UPDATE (c1, c2) ON t TO u`, and become PostgreSQL's column
  privileges.
  - A list may mix them with table privileges:
    `GRANT SELECT, UPDATE (c1) ON t`.
  - Errors: another privilege with a column list is ORA-00969, an unknown
    column ORA-00904, and a column named twice ORA-00957.
  - A `REVOKE` naming columns is ORA-01750, as on Oracle. Revoking the
    privilege from the whole table takes its column grants too, and
    `DROP COLUMN` takes the column's.
  - `ALL_COL_PRIVS`, `USER_COL_PRIVS` and their `_MADE` and `_RECD` forms
    list them.

**Whose rights a routine runs with.** As on Oracle, a procedure, function or
package runs with its owner's rights unless it says `AUTHID CURRENT_USER`. A
user granted EXECUTE on it reaches what the owner may, even without a grant on
the owner's tables.
- **Unqualified names:** the routine is created with its owner's schema first
  on its search path, so an unqualified name means the owner's object, in
  either mode.
- **`USER` and `SESSION_USER`:** the caller, as on Oracle.
- **`CURRENT_USER` and `CURRENT_SCHEMA`:** the owner. In single-role mode,
  `CURRENT_USER` is the one role.
- **`AUTHID CURRENT_USER`:** the caller's rights and search path. One
  difference remains for packages: an invoker-rights package still resolves
  unqualified names on its owner's path, because its members find each other
  through it.
- **`ALL_PROCEDURES.AUTHID`** shows which.
- **Invoker-rights routines in views, defaults and CHECKs:** refused in
  per-user mode, with ORA-03001. On Oracle, an `AUTHID CURRENT_USER` routine
  that a view calls runs with the view owner's rights. PostgreSQL runs it with
  the rights of whoever reads the view, and does the same for a column default
  or a CHECK constraint with whoever writes the row. A user could then have
  someone else, an administrator say, run their code. So a view, default or
  CHECK may not call a user's `AUTHID CURRENT_USER` routine, a package
  member's included. Declare the routine `AUTHID DEFINER`, Oracle's default,
  instead. When the routine and the view have the same owner, that runs it
  exactly as Oracle would. Built-in functions are not affected.

In single-role mode, grants are checked and recorded the same way, but every
user is the one role, so they enforce nothing beyond who sees a type.

A login connects to PostgreSQL once, straight as the user's role, and costs no
more than in single-role mode. The exceptions connect as the connection role
first, which makes or repairs the user's role, and then as the user's:
- a process's first login;
- a user's first login;
- a proxy login, whose target is only known later;
- a login whose role fails its checks.

### Upgrades

The Mirror keeps two things in its database:
- the dictionary: views, helper functions and types;
- the data: accounts, users' roles, recorded grants and columns, object
  tables.

A newer release connecting to the database installs its own dictionary, and
brings the data up to date in steps, each recorded in the database. So upgrading
is installing the new seerdb and restarting the Mirror, with nothing to run by
hand.

- **One release per database at a time.** Two releases sharing a database
  each install their own dictionary in turn. Once a newer one has moved the
  data on, the older refuses its sessions rather than misread it. Upgrade every
  Mirror serving a database together.
- **Within a major release:** a database set up by a released Mirror keeps
  working after every upgrade (*Stability*).
- **From the preview releases:** there is no upgrade path. Once general
  availability arrives, a database a preview release set up is refused with
  *set it up afresh*.

Take a backup of the database before upgrading, as for any schema change.

### Resource limits

What the Mirror bounds itself:
- **Packets:** a packet longer than the negotiated SDU closes the connection.
  So does a message longer than 1 MiB before login, or 1 GiB after it.
- **Logins:** a client has 60 seconds to log in, or the connection is closed.
- **Sessions:** `--max-sessions` caps the connections served at once. It is
  off by default; set it to what the database can take.

The size of a single statement's result and of a LOB are not bounded. Bound
the rest on the PostgreSQL side:

- **Sessions:** each Mirror session holds one PostgreSQL connection, and a
  login also opens short-lived ones to the auth database. `max_connections`
  caps them all. In single-role mode, so does `CONNECTION LIMIT` on the
  connection role. With per-user roles, each session runs as its user's role
  instead.
- **Long statements and idle transactions:** set `statement_timeout` and
  `idle_in_transaction_session_timeout` on the database
  (`ALTER DATABASE app SET ...`), so they apply to every user's role.
- **Memory:** a statement's rows and a LOB's value pass through the Mirror's
  process; bound it with the service manager (for example `MemoryMax=` under
  systemd).

### Native PostgreSQL

With `--native-sql` (`native_sql = yes` in the config file), a statement can
bypass translation and run as PostgreSQL:

```sql
SELECT /*+ PG */ CAST(jsonb_build_object('a', n) AS text) FROM generate_series(1, 3) AS g(n)
ALTER SESSION SET seerdb_dialect = 'postgres'   -- every statement native, until
ALTER SESSION SET seerdb_dialect = 'oracle'
```

This is how an application moves to PostgreSQL over the same connection, one
statement at a time. Binds stay Oracle's (`:name`, `:1`). Since an Oracle client
reads `::type` as a bind, write casts as `CAST(x AS type)`. A result of a type
with no Oracle form (`jsonb`, `uuid`, arrays, ...) is refused by name.

It is off unless the operator turns it on. Off, the `/*+ PG */` hint is ignored,
as Oracle ignores a hint it doesn't know, so the statement is translated as
Oracle SQL. `ALTER SESSION SET seerdb_dialect` is refused with ORA-02248, as
Oracle refuses a parameter it doesn't have. On, it is available to every
account, which is why the role matters.

**Native SQL in per-user mode has PostgreSQL's rules, not Oracle's.** The
Mirror's checks apply to Oracle SQL only. With native SQL, a user can create
what PostgreSQL allows, including code that runs with the rights of another
user who touches their objects:
- a `SECURITY INVOKER` function called from a view, a default, a CHECK or an
  index expression;
- a trigger whose function is `SECURITY INVOKER`, which runs as whoever
  writes the table;
- a row-level security policy that calls such a function.

This is how PostgreSQL behaves for its own users, and its documentation warns
about it. A user, an administrator above all, should not read or write
another user's objects without trusting their owner. Turn native SQL on in
per-user mode only for users who may run code with each other's rights.

## Passthrough

The passthrough presents what its upstream speaks: it logs in once at start-up
with the first account and presents the protocol version it negotiates, unless
`--field-version` sets one.

Each client session opens its own upstream session, with the same user name and
password the client logged in with. So every account the Mirror serves must
exist upstream with the same password.

The Mirror keeps those accounts as the PostgreSQL backend does (*Accounts*):
from `[clients]` and `MIRROR_USERS`, or with `--auth-conninfo` in a PostgreSQL
database's `seerdb_auth.accounts`. That needs psycopg (`seerdb[mirror]`). It
follows what the upstream accepts: once `CREATE USER ... IDENTIFIED BY`,
`ALTER USER ... IDENTIFIED BY` or `DROP USER` succeeds upstream through the
Mirror, or a client changes its password, the Mirror's accounts change too. With
an auth database those changes outlive a restart. A user created upstream some
other way has to be added to the Mirror's accounts too.

Uses:

- **Testing a client.** Run its suite through the Mirror against a real database.
  A failure that the direct run doesn't show is a Mirror protocol gap.
- **Capture.** `--log-level DEBUG` logs each statement the Mirror dispatches,
  with how it decoded the call.
- **Migration.** Put the passthrough in front of the application today, and
  replace it with the PostgreSQL backend later, with no change to the
  application.

## Security

This section states the position as it stands. General availability waits on
a security review ([#1687](https://github.com/seerdb/seerdb/issues/1687)) and
the fixes it brings, each filed in the milestone
[mirror-security-hardening](https://github.com/seerdb/seerdb/milestone/52).
This section is revised when the review closes.

**The threat model.** The Mirror is built for a network its operator controls:
localhost, or behind a firewall or VPN that admits only your own hosts. Its
clients are applications you run. Exposing it to the internet is outside that
model until the review closes.

**What is in place:**
- **Before login,** a client is bounded (*Resource limits*):
  - packets no longer than the negotiated SDU;
  - messages of at most 1 MiB;
  - 60 seconds to log in;
  - 30 seconds for a TLS handshake;
  - `--max-sessions` connections at once.
- **Logins** are O5LOGON, mutual as Oracle's is. Failed logins are delayed and
  locked out per user name, and the answers don't tell which accounts exist
  (*Accounts*).
- **Pre-10g logins are off by default.** A client from before 10g, such as JDBC
  thin 9.2, logs in with O3LOGON, which seals the session key and the password
  with DES under the account's old DES password hash. Anyone who captures such
  a login can crack the password offline. The Mirror refuses it with ORA-28040,
  as 18c and later do, unless it runs with `--allowed-logon-version 8`, and then
  it says so in its log as it starts. The setting is the whole Mirror's, for
  every account. The DES hash is derived from the password at each such login
  and kept nowhere, so turning it on stores nothing weaker. Through a
  passthrough, the exposure is on the client's link to the Mirror alone: the
  Mirror logs in to the upstream with its own, modern login. Use TLS on that
  link if you turn it on.
- **Pre-10g passwords keep their case.** A password is compared as it was
  set, as 11g compares it by default. The ODBC driver 8.1.7 upper-cases the
  password it sends, so a password with lower-case letters fails from it with
  ORA-01017. `--pre10g-case-insensitive-passwords` (config key
  `pre10g_case_insensitive_passwords`) compares a pre-10g client's password
  without case, as Oracle does at `SEC_CASE_SENSITIVE_LOGON = FALSE`. It is
  off by default and takes `--allowed-logon-version 8`; it weakens the check,
  since fewer guesses find a password, and the Mirror says so in its log as it
  starts. Modern clients' logins keep their case either way.
- **Passwords:**
  - The Mirror holds each one as it is, because O5LOGON needs it. Keep the
    config file readable by the Mirror's account only, and keep the auth table
    behind its own role (*Accounts*).
  - The log, the migration profile and the translation report never record a
    password a statement carries (`IDENTIFIED BY`, `REPLACE`).
- **The wire:**
  - TLS authenticates the server, and with `--tls-ca` the client.
  - ANO encrypts, but doesn't authenticate the server.
  - Beyond localhost, use TLS.
- **Users:** per-user roles let PostgreSQL itself keep users apart
  (*Per-user roles*).
- **Browser endpoints:** the WebSocket listeners check an origin allow-list,
  authenticate before any backend work and count against `--max-sessions`.

**How to run it until the review closes:**

- **Who can reach it.** Keep the default listen address (`127.0.0.1`), or put
  the Mirror behind a firewall that admits only your own hosts. The bounds above
  limit what an unauthenticated client can do, but they are not the review.
- **Who logs in.**
  - In single-role mode, every account can do more than an Oracle user of the
    same name could: manage the other accounts, including their passwords, and
    read any file the PostgreSQL role can, through DIRECTORY objects. Serve
    only accounts that may see each other's data (*One tenant per database*).
  - With per-user roles, those are the configured administrators' alone, and
    PostgreSQL keeps the users apart (*Per-user roles*). With native SQL on,
    a user can have another run their code (*Native PostgreSQL*).
- **What the role may do.** The connection role is the boundary of
  single-role mode, and with native SQL a client can use whatever it may
  (*Which role to connect as*). Never a superuser; no server-file or
  server-program privileges unless you need them.
- **The wire.** Use TLS (`--tls-cert`) beyond localhost. ANO alone doesn't
  authenticate the server.
- **The browser endpoints.** Give `--ws-origin`, and serve them as `wss://`
  only.

**Reporting a vulnerability:** privately, as [SECURITY.md](../SECURITY.md)
describes, never in a public issue.

## Running it

**Under a service manager.** The Mirror runs in the foreground and logs to
standard error, so a service manager can supervise it. A systemd unit, for
example:

```ini
[Unit]
Description=seerdb Mirror
After=network-online.target

[Service]
User=mirror
ExecStart=/opt/mirror/venv/bin/seerdb-mirror --config /etc/seerdb-mirror/mirror.ini
Restart=on-failure
MemoryMax=2G

[Install]
WantedBy=multi-user.target
```

- **Stopping:** SIGTERM stops it as an interrupt does, and writes the migration
  profile if one is being recorded.
- **The profile:** SIGUSR1 writes it without stopping.
- **Configuration changes:** there is no reload. Restart the Mirror to apply
  them.

**Containers.** There is no official Mirror image. Install `seerdb[mirror]` into
a Python image, run `seerdb-mirror` as its command, and give it `--host 0.0.0.0`
so the container's port is reachable. The database side has its own recipe:
[`examples/mirror-pg.Dockerfile`](../examples/mirror-pg.Dockerfile) builds
PostgreSQL 19 with the extensions the Mirror uses; 16 and later serve.

**The log** (`--log-level`):
- **WARNING:** what an operator must see, such as the start-up notice and a
  deprecated option.
- **INFO, the default,** adds each login and each session's end, with the
  client's address and user, and password changes.
- **DEBUG** adds every statement the Mirror dispatches, with how it decoded the
  call. That is the application's SQL. It is redacted of passwords, but treat a
  DEBUG log as holding application data.

**Health checks.** The Mirror has no health endpoint. A TCP connect checks that
it listens. A login with a monitoring account and `SELECT 1 FROM dual` checks
the whole path, the backend included. Give that account nothing else.

**Backups.** Over PostgreSQL, everything the Mirror keeps is in the database:
the dictionary, the accounts if you use `--auth-conninfo`, and the records
(*Upgrades*). Back up the database as you would any PostgreSQL database. The
config file holds the remaining state: the listener, the backend and the
configured accounts.

## Migration profile

`--profile FILE` records what every session runs, statement by statement, with
either backend. Run the application once through a passthrough Mirror in
front of Oracle and once through the Mirror over PostgreSQL, and the two
recordings say where PostgreSQL is slower.

Statements are grouped by a fingerprint: the text with its literals and binds
each a `?`, comments dropped, words in upper case and spacing ignored. So
`WHERE id = 1` and `WHERE id = :x` are one statement. For each one the profile
keeps:

- calls, rows in and out, total and mean time, and p50 / p95 / p99 from a
  sample of up to 1000 calls;
- errors by ORA code, and the kind of call: `execute`, `plsql`, `executemany`,
  or `lob` for a BFILE read;
- one example of the statement as the client sent it;
- over PostgreSQL, the statements the Mirror sent PostgreSQL per call, the
  time spent waiting on PostgreSQL apart from the Mirror's own, and the
  PostgreSQL text the statement ran as.

Fetches are served from what the statement already fetched, so their rows
count toward it. The Mirror serves LOB reads itself, except a BFILE's.

The file is JSON, written whole. It is written when the Mirror stops (an
interrupt or SIGTERM), on `SIGUSR1`, and as sessions end, at most every 10
seconds:

```sh
kill -USR1 $(pgrep -f seerdb-mirror)    # write the profile now
```

It also records the time the profiler itself took (`profiler_seconds`). Over
seerdb's integration suite through the Mirror over PostgreSQL that was under 1% of
the time recorded.

### Comparing two profiles

```sh
seerdb-mirror profile compare oracle.json postgres.json --html report.html
```

The first profile is the baseline (the run against Oracle), the second the
candidate (the run over PostgreSQL). The two are joined by fingerprint. A
statement that only one run saw, such as one that failed on one side, is
listed apart.

Statements are ranked by the time the candidate loses on them: the difference
in mean time per call, times the candidate's calls. They are not ranked by the
ratio: twice as slow on a statement called a million times outranks fifty
times as slow on one called twice. The ratio is shown alongside.

For each statement the report gives:
- calls, mean, total and p95 time on each side;
- errors by ORA code on each side;
- over PostgreSQL, the statements the Mirror sent PostgreSQL per call, and a
  call's time split between waiting on PostgreSQL and the Mirror's own.

That split says where to look. The **fix** column names the larger part of the
loss:
- **Mirror:** the Mirror's own time per call, so its emulation is the cost;
- **SQL:** PostgreSQL's time beyond Oracle's whole call, so the statement itself is the cost.

The command prints a plain-text summary of the top statements (`--top N`,
default 20). `--html FILE` also writes a self-contained HTML report of all of
them.

Two runs compare only on similar hardware, network and data volume. Both
reports say so, and show what the recordings can about each run: sessions,
calls, the time recorded, and the rows read and written.

### Suggestions

For each statement that loses time, both reports suggest how to win it back.
Each suggestion shows the statement as the client sent it, beside the
PostgreSQL text it ran as, as a starting point for a native rewrite. Each
suggestion also says whose fix it is:
- **application:** a rewrite the application can send over the same
  connection (see *Native PostgreSQL*);
- **Mirror:** a cost of the Mirror's emulation that every application pays.
  That's a Mirror performance issue to report, not a rewrite.

| rule | when | fix |
|---|---|---|
| index | a function around a column in a condition (`trunc(d) = :x`, `upper(name) = :x`): PostgreSQL cannot use an index on the column | application: compare the column itself (a range in place of `trunc`), or index the expression |
| anonymous block | a PL/SQL block that runs as a PostgreSQL `DO` block, planned afresh on every call | application: create it once as a PostgreSQL function and call that |
| helper per row | a query of 10 rows or more per call that runs one of the Mirror's `sys.*` helpers per row (`sys.deref`, `sys.ora_rowid`) | application: a rewrite without the Oracle feature, such as a join in place of a DEREF |
| statements per call | the Mirror sends PostgreSQL more than 1.5 statements per call above the usual (about 2 for a query, 4 for anything else), over at least 10 calls | Mirror |
| ROWID | an INSERT that asks PostgreSQL for the new row's ROWID, for the reply Oracle gives, whether or not the application reads it | Mirror |

The rules start from what the Mirror's own performance work measured, and
grow with the patterns that real recordings show.

## Performance

`tools/mirror_benchmark.py` runs `tools/benchmark.py` against Oracle directly
and through each kind of Mirror, plaintext and with ANO, and lays the results
side by side (#1866):

```sh
SEERDB_TEST_HOST=... SEERDB_TEST_PORT=... SEERDB_TEST_SERVICE=... \
SEERDB_TEST_USER=... SEERDB_TEST_PASSWORD=... MIRROR_PG='host=... dbname=...' \
    python3 tools/mirror_benchmark.py --scale 2000
```

**Measured 2026-10-17**, scale 2000, with:
- the client and the Mirror on one host;
- Oracle 23ai and PostgreSQL 16 on another, across a LAN;
- ratios to Oracle directly.

| scenario | direct | passthrough | passthrough + ANO | over PG | over PG + ANO |
|---|---|---|---|---|---|
| connect + close (20) | 1.9 s | 1.1x | 2.1x | 1.9x | 2.4x |
| a one-row query (200) | 1.3 s | 1.1x | 1.0x | 1.1x | 1.1x |
| a PL/SQL call (200) | 1.1 s | 1.3x | 1.1x | 1.1x | 1.5x |
| an insert, row by row (2000) | 11.7 s | 1.0x | 1.1x | 1.3x | 1.2x |
| `executemany` (2000 rows) | 0.05 s | 3.0x | 2.7x | 5.0x | 5.2x |
| `fetchall` (2000 rows) | 0.16 s | 1.1x | 1.1x | 0.3x | 0.3x |
| a 1 MiB CLOB written (5) | 3.3 s | 3.0x | 3.0x | 2.5x | 3.1x |
| a 1 MiB CLOB read (5) | 1.0 s | 1.4x | 1.5x | 0.7x | 0.8x |

Read them as follows:

- **The passthrough costs almost nothing per call.** Its exceptions are
  `executemany` and LOB writes.
- **Over PostgreSQL, a small call now costs about what Oracle's does.** On
  2026-10-14, on the same hosts, a one-row query took 4.4x and a connect 7.1x,
  because each Oracle call cost several PostgreSQL round trips. The round-trip
  work (milestone mirror-pg-performance, now closed; #1331, #1939) brought that
  to about one.
  `executemany` is still 5x, and bulk fetches and LOB reads are faster than
  Oracle's.
- **Known open cost:** some plain INSERTs send PostgreSQL about twice the usual
  number of statements per call
  ([#2392](https://github.com/seerdb/seerdb/issues/2392)). General
  availability needs every such issue fixed or accepted.
- **Encryption** costs most at connect (the key exchange), and little per call.

## Known limits

The PostgreSQL backend does not reproduce all of Oracle. The main limits:

- **Invalid UTF-8** cannot be stored in a string column (#1659).
- **`JSON_QUERY … PRETTY`** returns the compact text: PostgreSQL's pretty
  form isn't Oracle's, so the clause is not kept
  ([#2679](https://github.com/seerdb/seerdb/issues/2679)).
- **A `JSON_TABLE` column** differs from 23ai in two places
  ([#2679](https://github.com/seerdb/seerdb/issues/2679)):
  - a BOOLEAN column over a JSON number is TRUE or FALSE, where 23ai gives NULL;
  - sibling `NESTED` columns' rows come in the other order. They are the same
    rows, and neither side orders them without an ORDER BY.
- **A `JSON_EXISTS … PASSING` text value compared with a JSON number** is
  false: `PASSING '2' AS "v"` doesn't match `2` in `$?(@.a == $v)`. 23ai
  converts the text and answers true. PostgreSQL's jsonpath never equates a
  string with a number. Pass the value as a number
  ([#2679](https://github.com/seerdb/seerdb/issues/2679)).
- **A JSON path's Oracle-only item methods** are refused by PostgreSQL's
  jsonpath as a syntax error: `numberOnly()`, `stringOnly()`, `booleanOnly()`,
  `float()`, `length()`, `upper()` and the like. The SQL/JSON standard's
  `.number()`, `.string()`, `.date()`, `.timestamp()`, `.boolean()`,
  `.double()`, `.size()` and `.type()` work, from PostgreSQL 17
  ([#2679](https://github.com/seerdb/seerdb/issues/2679)).
- **Only a foreign key and a CHECK can be disabled**, a foreign key from
  PostgreSQL 18 and a CHECK from 19 (*By PostgreSQL version*). `DISABLE` of a
  NOT NULL, `DISABLE` / `ENABLE` of a PRIMARY KEY or UNIQUE constraint,
  `ENABLE NOVALIDATE` of an existing constraint, and `CASCADE` or `KEEP INDEX`
  on either are refused with ORA-03001: PostgreSQL can't switch those off and
  on ([#2663](https://github.com/seerdb/seerdb/issues/2663)). A CHECK declared
  `ENABLE NOVALIDATE` or `DISABLE VALIDATE` is refused too
  ([#2681](https://github.com/seerdb/seerdb/issues/2681)).
- **A NOT NULL added `NOVALIDATE`** checks the whole row a later UPDATE writes.
  An UPDATE of another column of a row that was already NULL there is refused
  with ORA-01407, where Oracle checks only new values and lets it through
  ([#2752](https://github.com/seerdb/seerdb/issues/2752)).
- **Fractional seconds** stop at six digits; a `TIMESTAMP(9)` is a
  `TIMESTAMP(6)`.
- **A WITH TIME ZONE value keeps no region.** It keeps its instant and its
  offset, so a value made at `'Europe/Berlin'` is one at `+02:00` from then on.
  `TZR` in a format prints the offset where Oracle prints `EUROPE/BERLIN`;
  `EXTRACT(TIMEZONE_REGION ...)` and `EXTRACT(TIMEZONE_ABBR ...)` are refused,
  where Oracle gives the region and its abbreviation. Arithmetic across a
  daylight-saving change keeps the offset:
  `FROM_TZ(TIMESTAMP '2020-03-28 12:00:00', 'Europe/Berlin') + INTERVAL '1' DAY`
  is 2020-03-29 12:00 +01:00, the instant 23ai shows as 13:00 +02:00.
  Lifting this means a region field in the stored value
  ([#2628](https://github.com/seerdb/seerdb/issues/2628)). A TIMESTAMP
  literal with a region, `TIMESTAMP '2020-03-28 12:00:00 Europe/Berlin'`,
  gets the instant and offset `FROM_TZ` gives it, and the same holds for it
  from then on.
- **A WITH TIME ZONE value's UTC time by 1582-10-15.** Where a value's
  offset puts its UTC time on the other side of 1582-10-15 from its wall
  clock, the UTC time is PostgreSQL's, a day in the gap ten days from
  Oracle's. That happens only within 14 hours of the switch, and only to the
  UTC time, not to the wall clock (*Dates before 1582-10-15* above).
  `SYS_EXTRACT_UTC(TIMESTAMP '1582-10-15 01:00:00 +03:00')` and
  `AT TIME ZONE 'UTC'` give 1582-10-14 22:00, where Oracle gives 10-04 22:00.
  The bytes the value is sent as carry the same UTC time. A cast to WITH LOCAL
  TIME ZONE after a crossing the other way, `TIMESTAMP '1582-10-04 23:00:00
  -03:00'`, is ten days off too: 1582-10-05 04:00 at +02:00, where Oracle gives
  10-15 04:00. Lifting this means storing the UTC time in Oracle's form
  wherever a value is built
  ([#2600](https://github.com/seerdb/seerdb/issues/2600)).
- **`SYSDATE`, `CURRENT_DATE`, `SYSTIMESTAMP` and `CURRENT_TIMESTAMP` in
  PL/SQL** read the clock each time they are evaluated, as Oracle's PL/SQL
  does, so a `WHILE SYSDATE < t` loop ends. In SQL they are the statement's start, once
  per statement, as in Oracle. A query inside a block, though, reads the clock
  again on every row, where Oracle gives it one time for the statement
  ([#2717](https://github.com/seerdb/seerdb/issues/2717)).
- **A virtual column** (`col [type] [GENERATED ALWAYS] AS (expr) [VIRTUAL]`) is
  a STORED generated column on every PostgreSQL version, so its value takes
  space and is computed when the row is written. PostgreSQL 18's VIRTUAL
  refuses the Mirror's NUMBER arithmetic, its dates and its LOBs in the
  expression, where STORED takes them on 16 to 19 alike. Its value, a filter on
  it, the dictionary's `VIRTUAL_COLUMN`, and ORA-54013 / ORA-54017 for a value
  written to it are Oracle's. What differs
  ([#2680](https://github.com/seerdb/seerdb/issues/2680)):
  - `TO_CHAR` with a format is refused with ORA-54002, which Oracle gives only
    for an expression that isn't deterministic, such as `SYSDATE`. PostgreSQL's
    `TO_CHAR` with a format isn't immutable. Without a format it is taken.
  - `DATA_DEFAULT` gives the expression as written, `a * 2`, where Oracle gives
    its own rendering, `"A"*2`.
  - With no type declared, a text expression is a `VARCHAR2(4000)` where Oracle
    sizes it from its operands, and a declared length isn't checked against the
    expression's widest value (Oracle refuses `VARCHAR2(5)` for `TO_CHAR(a)`).
  - `ALTER TABLE ... MODIFY` of a virtual column's expression isn't translated.
- **A function in a `WITH` clause** (`WITH FUNCTION f ... SELECT f() ...`,
  12c and later) is a syntax error: PostgreSQL has no function local to a
  query. Create the function instead
  ([#2734](https://github.com/seerdb/seerdb/issues/2734)).
- **`NTH_VALUE … FROM LAST`** is refused: PostgreSQL counts from the first row
  of the frame only. `FROM FIRST`, the default, works. Over a frame of the
  whole partition (`ROWS BETWEEN UNBOUNDED PRECEDING AND UNBOUNDED FOLLOWING`),
  reversing the window's `ORDER BY` gives the same row
  ([#2741](https://github.com/seerdb/seerdb/issues/2741)).
- **A JSON path that cannot be parsed** is ORA-40442, which is also 23ai's
  code for most such paths. For a method it does not know, such as
  `$.a.foo()`, 23ai gives ORA-40597 with the same text. `upper()` and
  `lower()` on a number give NULL in `JSON_VALUE`, where 23ai turns the
  number into text first: `'5'`
  ([#2742](https://github.com/seerdb/seerdb/issues/2742)).
- **`MEDIAN`** works as an aggregate, exact over a `NUMBER` and a `DATE`. As an
  analytic function (`MEDIAN(x) OVER (PARTITION BY ...)`) it is refused, since
  PostgreSQL has no exact median it can window.
- **`ROWNUM`** works as a top-N filter only. With `ORDER BY`, `GROUP BY`,
  `DISTINCT`, an aggregate, a set operator or `OR` at the same level, it is
  refused by name.
- **`ROWID`** is PostgreSQL's `ctid`, which changes when a row is updated or the
  table is vacuumed. `DBMS_ROWID` is not there.
- **PL/SQL packages, partly.** They have no package variables or initialization
  section. A `COMMIT` inside a routine waits until the call ends. A `ROLLBACK`
  inside one fails.
- **A caught exception undoes more than on Oracle.** Oracle undoes only the
  statement that failed. When a PL/SQL block's handler catches an exception,
  everything the block did before it is undone too, including work in
  routines it called and in nested blocks. Take a block that inserts a row,
  calls a procedure that inserts another and raises, then catches the error
  and inserts a third. Oracle keeps all three rows; the Mirror keeps only the
  third. PostgreSQL catches an exception by rolling back a subtransaction
  around the protected code, and only PostgreSQL itself could change that
  ([#2428](https://github.com/seerdb/seerdb/issues/2428)).
- **`SQLCODE` and `SQLERRM`** in a handler give the code the error would reach
  the client with, +100 for `NO_DATA_FOUND`, and 0 outside a handler, as on
  Oracle. `SQLERRM`'s text is Oracle's for the common errors and PostgreSQL's
  for the rest. A unique violation, for one, doesn't carry 23ai's
  constraint-and-columns text. Where the Mirror reports an error under a
  different code than Oracle, `SQLCODE` gives the Mirror's: a failed
  `TO_NUMBER` in a PL/SQL assignment is -1722 here, -6502 on Oracle.
  `SQLERRM(n)` knows only the messages the Mirror itself uses.
- **Exceptions a block declares itself** (`e EXCEPTION`, `RAISE e`,
  `WHEN e`) work as on Oracle, a package's among them. Each is a PostgreSQL
  error code of its own, `U` and four letters or digits, taken from a hash of
  where it's declared. In principle two exceptions could hash to the same code
  and catch each other. `PRAGMA EXCEPTION_INIT` works for an Oracle error
  PostgreSQL raises under one error code of its own, such as -1476
  (`ZERO_DIVIDE`), and for the application range -20000 to -20999. It's
  refused for an error that shares a code or has none
  ([#2444](https://github.com/seerdb/seerdb/issues/2444)).
- **Object types** have no methods. A collection computed in a query fetches as
  a plain array.
- **A nested table has no gaps.** In PL/SQL, `DELETE(n)` of one element is
  refused with ORA-03001 when it runs: a PostgreSQL array holds no gap, and
  renumbering the elements after it would change what the code reads. A
  VARRAY's and a nested table's other methods and elements behave as Oracle's,
  their errors included
  ([#2547](https://github.com/seerdb/seerdb/issues/2547)).
- **Privileges.** Object grants are enforced with per-user roles only. In
  single-role mode they are recorded, and decide only who sees a type (*One
  tenant per database*). System privileges and roles are accepted and do
  nothing.
- **DIRECTORY and BFILE.** Files are read on the PostgreSQL host. `DBMS_LOB`'s
  file routines are not there.
- **Editions** are kept by name only; objects are not versioned per edition.
- **`VECTOR`** columns of `FLOAT32` hold at most 16000 dimensions, pgvector's
  limit (#1734).
- **SQL domains and annotations** are supported on columns only.
- **Sessionless transactions** resume only within the same Mirror process.
- **Transaction priority** is recorded and reported, but has no effect.
- **A quoted lower-case identifier**, such as `"t1"`, comes back upper-case.
- **`FM` in a datetime format** is a toggle on Oracle: fill mode stays off for
  every element after it, until a second `FM`. The Mirror applies it this way
  in a `TO_CHAR` format written as a literal, and in a session's
  `NLS_DATE_FORMAT` and `NLS_TIMESTAMP_FORMAT`. A format from a bind or a
  column takes PostgreSQL's reading, where `FM` affects only the next element
  ([#2607](https://github.com/seerdb/seerdb/issues/2607)).
- **`TO_DATE` reads its input against the format as Oracle does**: a zero
  or out-of-range field, input shorter than the format or text after it, and
  FX's exact matching are refused with Oracle's codes (ORA-01830 to
  ORA-01862). A blank value is ORA-01840, 23ai's; 11.2 gives ORA-01841. A year
  or month left out is today's, and RR's window and SYYYY's sign apply to a
  format from a bind too
  ([#3065](https://github.com/seerdb/seerdb/issues/3065)). A format with an
  element the Mirror doesn't read itself, such as `DY`, `IW`, `Q` or `FF`, is
  left to PostgreSQL's reading, which takes much that Oracle refuses.
- **Date languages.** `TO_CHAR` and a date made text write month and day
  names, AM / PM and AD / BC in the `NLS_DATE_LANGUAGE` of the third
  argument or the session, all 84 of 23ai's languages with 23ai's names
  ([#3073](https://github.com/seerdb/seerdb/issues/3073)). 11.2 has 63 of
  them, and a few of its names differ from 23ai's, mostly in case after a
  period (`N.Chr.` against `N.chr.`). `TO_DATE` reads only English names and
  takes no language argument
  ([#3081](https://github.com/seerdb/seerdb/issues/3081)). `ALTER SESSION SET
  NLS_LANGUAGE` sets the date language alone, leaving messages and
  `NLS_SORT` as they were. An `ALTER SESSION` that sets a language together
  with another parameter is accepted and does nothing.
- **A datetime format's elements, whatever the value's type.** `TO_CHAR`
  prints a DATE's `FF`, `X`, `TZH`, `TZM`, `TZR` and `TZD`, and a TIMESTAMP's
  `TZH` and `TZM`, where Oracle refuses them with ORA-01821
  ([#3090](https://github.com/seerdb/seerdb/issues/3090)). A TIMESTAMP's
  `TZR` is `+00:00` and its `TZD` nothing, as Oracle prints them.
- **Oracle's own quirks in spelt and suffixed date elements** are not
  copied: where Oracle cuts a suffix short (`SCCTH` is ` 21S`, `TZHTH`
  `+02N`) or overflows a buffer (`CC` of 9999, `SYYYYSP` of a BC year), the
  Mirror writes the suffix whole and prints the value. `FF` with `SP`, which
  Oracle spells as all nine digits whatever the precision, is not spelt.
  `DSP` at a format's start, which Oracle reads as `DS` and then `P` and
  refuses, is the day spelt
  ([#3094](https://github.com/seerdb/seerdb/issues/3094)).
- **`TO_CHAR`'s `V`, and a negative number rounded to zero.** A number
  format's `EEEE`, `X`, `B`, a currency between digits, and a number too
  wide for its format are Oracle's
  ([#3073](https://github.com/seerdb/seerdb/issues/3073)), but `V` drops the
  leading zeros of the digits it writes, `0.01` in `9V99` printing `1` where
  Oracle prints `01`, and a negative number that rounds to zero loses its
  sign: `TO_CHAR(-0.4, '9')` is ` 0`, where Oracle writes `-0`
  ([#3079](https://github.com/seerdb/seerdb/issues/3079)).
- **XMLTYPE's methods**, such as `getClobVal()` and `getStringVal()`, are
  refused with ORA-00900; an XMLTYPE column stores and reads back
  ([#2904](https://github.com/seerdb/seerdb/issues/2904)).
- **`UTL_RAW.COPIES` and `UTL_RAW.OVERLAY`** refuse a result past 2000 bytes
  with ORA-06502, as Oracle does in SQL, even inside a PL/SQL block, where
  Oracle takes up to 32767 bytes. `UTL_RAW.CAST_TO_NUMBER` refuses the images
  of Oracle's NUMBER infinities (0x00 and 0xFF65), which Oracle reads as `-~`
  and `~`.

The full list, with the reasons, is in the backend module's docstring
(`seerdb/server/backends/postgres.py`). Where the backend accepts more than
Oracle on purpose, such as JSON with duplicate keys, it's listed under
*Deliberate differences from Oracle*.

One limit applies to the Mirror itself, whatever the backend: **the clients it
serves.** Those are thin clients from 10.2 on, and sqlplus / OCI from 10.2 on,
and JDBC thin 9.2 at `--allowed-logon-version 8`. sqlplus / OCI 9.2 is served
there too, its statements as 10.2's are, and its own startup queries through
the older cursor calls they use. sqlplus 8.1.7 is served the same way, in
8i's forms, but for its XMLTYPE
columns, which are refused with ORA-03115: sqlplus 8.1.7 hangs up on 11.2.0.2's
too. The 8.1.7 utilities don't know AL32UTF8, which came with 9i: SQL*Loader
stops with SQL*Loader-282 and exp after `SYS.EXU8CSET`, as they do against
11.2.0.2. `--oci8i-charset UTF8` describes the database to an OCI 8.1.7 client
as UTF8 instead; the data stays the UTF-8 the backend returns, so a character
outside the BMP reaches it as 4-byte UTF-8, which UTF8 (CESU-8) doesn't define.
Clients from 9.2 on are told AL32UTF8 either way. With it, SQL*Loader 8.1.7
loads by its conventional path; its direct path is refused with ORA-02371, as a
server from 9i on refuses an 8.1.7 loader's, and exp
and imp are not served
([#2893](https://github.com/seerdb/seerdb/issues/2893)). Nor is svrmgrl 8.1.7,
which speaks the Oracle7-era cursor calls at 8i's widths and is dropped at its
login ([#2899](https://github.com/seerdb/seerdb/issues/2899)). JDBC thin 8.1.7
isn't served either: it speaks version 5 of the protocol negotiation, and like
the 8.1.7 utilities it can't log in where the database is AL32UTF8
([#2901](https://github.com/seerdb/seerdb/issues/2901)). Nor are exp, imp and
SQL*Loader 9.2, whose binds in the older cursor calls and in a piggybacked
OALL8 aren't read yet ([#2902](https://github.com/seerdb/seerdb/issues/2902)).
SQL*Loader 8.1.7's `0x68` calls are answered without a commit; its rows are
committed at its logoff, so a load that dies partway may keep fewer rows than
on Oracle ([#2905](https://github.com/seerdb/seerdb/issues/2905)). By
default a client from before 10g, JDBC thin 9.2 or sqlplus 9.2 or 8.1.7, is refused
with ORA-28040 (*No matching authentication protocol*), as 18c and later
refuse it. With `--allowed-logon-version 8` JDBC
thin 9.2 logs in, as to 11.2.0.2, which the session presents, and its SQL
statements are served: DDL, DML and queries of NUMBER, VARCHAR2, CHAR, DATE,
TIMESTAMP and RAW columns, with binds of those types and batches, and PL/SQL
blocks with IN, OUT and IN OUT binds of those types. A query's CLOB, NCLOB
and BLOB columns are served too, each LOB's length and content read through
TTI_LOBOPS, and a statement binds a NULL of one. So are LONG, LONG RAW and
ROWID columns, and a statement's LONG or LONG RAW bound as a stream
(`setCharacterStream`, `setBinaryStream`). These are refused with
ORA-03115, and the session goes on
([#2906](https://github.com/seerdb/seerdb/issues/2906)):
- a bind or a column of another type;
- a LOB bound with a value, or written;
- any other call.

Where its replies differ from 11.2.0.2's, the programs checked above give the
same output:
- a LOB's locator, which names the Mirror's copy of its content, kept until
  its cursor runs again or is freed;
- a bind passed to a routine of the application's is IN OUT, where 11.2.0.2
  knows the routine's parameters;
- over PostgreSQL, a block that doesn't compile fails after its IN binds'
  values, not at its call;
- a block's error status carries no warnings;
- the SCN, a counter of the session's own;
- the offset of the first object name of a statement that succeeded, left 0;
- over PostgreSQL, the rowid of the last row a DML touched, which is 0;
- two fields 11.2.0.2 sets after an ORA-12899, left 0;
- a cursor's id, the lowest one free, where 11.2.0.2 doesn't always reuse a
  freed one;
- a query that fails as its rows are fetched, such as one dividing by zero,
  fails at its execute, since the session fetches the rows then.

## Troubleshooting

**The Mirror won't start.** It says why and exits. The common ones:
- `no accounts to serve`: list accounts under `[clients]` or in
  `MIRROR_USERS`, or keep them in a database with `--auth-conninfo`.
- `--per-user-roles needs --auth-conninfo`: per-user mode keeps each user's
  role password with the account.
- `cannot load the TLS certificate or key`: check the PEM files and that the
  Mirror's account can read them.
- For a passthrough, `give --field-version, or an account ... to probe the
  upstream with`: the Mirror logs in upstream once at start-up to learn the
  version to present.

**A client can't log in.**
- **ORA-01017:** the user name or password is wrong, or the account isn't one
  the Mirror serves. Names fold to upper case.
- **ORA-28000:** the name is locked after repeated failures. An administrator
  runs `ALTER USER name ACCOUNT UNLOCK`, or the Mirror restarts.
- **The client is refused before the password:** check what it negotiated.
  The log names a client below the version the Mirror serves (`client
  negotiated TTC field version ..., below the ... this Mirror serves`).
- **TLS fails:** recent clients, python-oracledb's thin mode among them, refuse
  a certificate without the standard extensions, such as an Authority Key
  Identifier. Issue it from a proper CA (*Encryption*). A client that requires
  ANO is refused by a Mirror run with `--encryption accepted`.

**Ordinary Oracle SQL fails.**
- **Built-in functions are missing** (`NVL`, `DECODE`, `TO_CHAR`,
  `ADD_MONTHS`, ...): orafce isn't installed in the database. The Mirror tries
  `CREATE EXTENSION orafce` when it connects. If its role may not, have an
  administrator create it (*What the database needs*).
- **A `VECTOR` column is refused:** pgvector isn't installed.
- **A statement is refused by name**, such as `ROWNUM` with `ORDER BY` at the
  same level: it is one of the *Known limits*, and the message says which.

**After an upgrade, sessions are refused.** Another Mirror serving the same
database is still on an older release. Upgrade every Mirror serving a database
together (*Upgrades*). A database a preview release set up is refused with *set
it up afresh*.

**It is slower than expected.** Record a migration profile and compare it with
one recorded through a passthrough in front of Oracle (*Migration profile*).
The report says whether the time is the Mirror's own or the statement's in
PostgreSQL.

## Writing a backend

The `Backend` protocol is promised from general availability (*Stability*), so
a backend of your own is supported.

- **Where it is defined:** in `seerdb/server/backend.py`, with the types it
  takes and returns.
- **What a backend implements:**
  - `capabilities`, the features it supports;
  - `authenticate(username)`, returning that user's password, which O5LOGON
    needs, or `None` to refuse. `credential_lookup` covers a plain map of
    accounts;
  - `execute(sql, binds)`;
  - `commit()`, `rollback()` and `close()`.
  
  Optional methods add features. A feature a backend doesn't have is refused
  with a clean ORA error, never mis-encoded.
- **Serving it:** `seerdb.serve(host, port, backend_factory=...)` serves it,
  with one backend per session.

[`examples/sqlite_backend.py`](../examples/sqlite_backend.py) is a small
complete one, over SQLite. [`examples/mirror_over_sqlite.py`](../examples/mirror_over_sqlite.py)
runs it. SQLite runs no PL/SQL, so it serves thin clients only: sqlplus's login
needs a backend that runs PL/SQL.
