<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/seerdb-mark-paper.svg">
  <img src="assets/seerdb-mark-ink.svg" alt="" width="76" align="right">
</picture>

# seerdb

A pure-Python driver for a proprietary database, implementing the
[DB-API 2.0](https://peps.python.org/pep-0249/) interface by speaking the
database's native wire protocol (TNS/TTC) directly over TCP.

No proprietary client libraries or SDKs are required.

[简体中文简介](README.zh-CN.md)

> **Independent project — not affiliated with Oracle.** seerdb is a clean-room,
> independent effort and is not affiliated with, endorsed by, or sponsored by
> Oracle Corporation. Oracle®, Oracle Database, and related names are trademarks
> of Oracle and/or its affiliates. seerdb reimplements the wire protocol for
> interoperability only.

## Status

seerdb is a functional pure-Python driver: the core DB-API 2.0 and SQL
surface is stable, and it already covers async connection pooling, server-side
scrollable cursors, 23ai types (JSON / `BOOLEAN` / `VECTOR`), and the SODA
document store. It is usable for the features listed below; the feature matrix
spells out what is and isn't supported.

[`ROADMAP.md`](ROADMAP.md) covers what is being worked on now, what comes
next, and the principle behind it.
[`docs/USE-CASES.md`](docs/USE-CASES.md) collects situations seerdb could fit,
and where each stops being the right tool.

The wire protocol is reverse-engineered and implemented incrementally as a
clean-room effort — see [`CONTRIBUTING.md`](CONTRIBUTING.md) for the rules
contributors are expected to follow (no Oracle proprietary sources, no
decompiled binaries, no copied error-message catalogs; public references and
packet captures are fine).

The package also contains **the Mirror** (`seerdb.server`) — a *server* side of
the same wire protocol, which makes a non-Oracle backend (PostgreSQL, SQLite, or
a real Oracle) answer Oracle clients such as `sqlplus` or a thin driver. It is
built for trusted networks, and semantic versioning covers what its guide lists
under *Stability*. `pip install "seerdb[mirror]"` adds what its PostgreSQL
backend needs, and `seerdb-mirror` starts one: see
[`docs/MIRROR.md`](docs/MIRROR.md). Its wire details live in
[`docs/PROTOCOL.md`](docs/PROTOCOL.md).
Everything below describes the client.

What works:

- TNS transport layer (packet framing, fragmentation, SDU negotiation)
- TTC presentation layer (token encoding/decoding)
- Authentication handshake (O3LOGON, O5LOGON with 128/192/256-bit keys)
- Token-based authentication: pass `access_token=` instead of a password to
  authenticate with an OAuth2 bearer JWT or an OCI IAM token (for Autonomous
  Database). Accepts a token `str`, a `(token, private_key_pem)` tuple (IAM
  signs the request header with RSA-SHA256), or a zero-arg callable returning
  either — so a short-lived token can be refreshed per connection. Sync and
  async. Needs the `token` extra — `pip install seerdb[token]`
- Kerberos login: `connect(externalauth=True)` with no user or password logs in
  as the principal of the ticket in your Kerberos credential cache (`kinit`),
  through the KERBEROS5 native-authentication exchange. The ticket is never
  forwarded to the database. Sync and async. Needs the `kerberos` extra —
  `pip install seerdb[kerberos]`
- Session setup and teardown
- SQL statement execution, full result-set decoding (DCB / RXH / RXD / BVC)
- DB-API 2.0 surface: `seerdb.connect()`, `Connection.cursor()`,
  `Cursor.execute / fetchone / fetchmany / fetchall / description /
  rowcount`, iteration protocol, context managers, PEP 249 exception
  hierarchy
- DB-API conveniences: `Connection.stmtcachesize` (read/write statement-
  cache size), `Connection.version` (server release string, e.g.
  `"11.2.0.2.0"`), `Cursor.rowfactory` (callable applied to each fetched
  row, invoked with the column values as positional arguments), and
  `Cursor.lastrowid` (ROWID of the last row an INSERT / UPDATE / DELETE
  touched). Sync and async
- Scrollable cursors: open with `conn.cursor(scrollable=True)`, then
  `Cursor.scroll(value, mode)` with `mode` in `relative` / `absolute` /
  `first` / `last` repositions the cursor and the next `fetchone()` returns
  the row at the new position (out-of-range raises `IndexError`). On 10g+
  the cursor is opened server-side and rows are fetched on demand as you
  scroll; pre-10g (9i, 8i) uses a client-buffered fallback. Sync and async
- Bind variables: `cur.execute(sql, [v1, v2])` (positional) or
  `cur.execute(sql, {"name": v})` (named, `:name` placeholders, case-
  insensitive). A name the plain form cannot express — a reserved word,
  or one starting with a digit — can be quoted as `:"name"`, which unlike
  the plain form is case-sensitive and is keyed with the quotes included:
  `{'"name"': v}`. A bind whose value cannot say what type it is — a
  `None` — takes its type from `cur.setinputsizes(name=seerdb.DB_TYPE_DATE)`
  (or positionally, or with a Python type); without that the server
  infers CHAR and rejects the comparison. The declaration applies to the
  next `execute` only. Accepted bind types are `int`, `float`, `Decimal`,
  `str`, `bytes`, `bool`, `datetime.date` / `datetime` (with optional
  timezone and microseconds), `datetime.timedelta` (→ INTERVAL DAY TO
  SECOND), `seerdb.IntervalYM(years, months)` (→ INTERVAL YEAR TO
  MONTH), and `None`. A plain `float` binds as NUMBER; wrap it in
  `seerdb.BinaryFloat(x)` / `seerdb.BinaryDouble(x)` to send a native
  32/64-bit IEEE-754 binary float (the only way to bind `inf` / `nan`,
  which a non-finite plain `float` also auto-routes to BINARY_DOUBLE).
  `str` and `bytes` binds round-trip into CLOB / BLOB columns at any
  size: a value larger than the regular ~32 KiB ceiling is streamed to
  the server across multiple TNS packets (tested byte-for-byte to
  hundreds of KiB on both 11g and 12c+)
- Anonymous PL/SQL blocks with bind variables: `cur.execute("BEGIN
  ... :x ...; END;", [val])` runs the block server-side
- Stored procedures and OUT / IN OUT binds: `cur.callproc(name,
  [in_val, out_var, ...])` where an OUT / IN OUT argument is a
  `cur.var(type)` (type is a Python type or an `seerdb` constant like
  `seerdb.NUMBER` / `seerdb.STRING` / `seerdb.DB_TYPE_TIMESTAMP` /
  `seerdb.DB_TYPE_TIMESTAMP_TZ` / `seerdb.DB_TYPE_BINARY_FLOAT` /
  `seerdb.DB_TYPE_BINARY_DOUBLE` / `seerdb.DB_TYPE_INTERVAL_DS` /
  `seerdb.DB_TYPE_INTERVAL_YM`). Seed an IN OUT value with
  `var.setvalue(0, v)`; read results with `var.getvalue()`, which gives
  back the Python type the `var` was created with — a `var(float)` reads
  as a `float` even though a NUMBER column can also be read as an `int`
  or a `Decimal`. `callproc`
  returns the argument list with OUT slots replaced by their values.
  OUT binds also work through `cur.execute` directly (pass a `Var`).
  Stored functions: `cur.callfunc(name, return_type, [args...])` returns
  the function's value (`return_type` is a Python type or `seerdb`
  constant). A REF CURSOR OUT parameter is a `cur.var(seerdb.CURSOR)`;
  after the call `var.getvalue()` is a ready-to-fetch nested cursor.
  Available on both the sync and async cursors
- Array DML: `cur.executemany(sql, [row1, row2, ...])` binds every row
  and executes the whole batch in a single server round trip (one parse,
  N iterations) instead of one `execute` per row; `cursor.rowcount`
  reflects the total rows affected. Column types are taken from the
  first row. A PL/SQL block runs a row at a time, as the server takes it
  (#2480). Sync and async
- Python type coercion for fetched values: NUMBER → `int` / `Decimal`,
  VARCHAR2 / CHAR → `str` (charset-aware), DATE / TIMESTAMP / TIMESTAMP
  WITH TIME ZONE → `datetime.datetime` (a named-region zone, e.g.
  `US/Eastern`, resolves to the correct DST-aware offset via the stdlib
  `zoneinfo`, not a frozen Oracle offset table), BINARY_FLOAT / BINARY_DOUBLE →
  `float`, INTERVAL DAY TO SECOND → `datetime.timedelta`, INTERVAL YEAR
  TO MONTH → `seerdb.IntervalYM`, ROWID → `str` (the 18-char extended
  rowid, usable directly in a `WHERE ROWID = :r` bind), UROWID → `str`
  (the `*`-prefixed universal rowid, e.g. for index-organized tables),
  LONG → `str`, LONG RAW → `bytes`, NULL → `None`
- TLS connections (pass `ssl=True` to `seerdb.connect` for the system
  trust store; or `ssl={"ca_certs": ..., "certfile": ..., ...}` for a
  custom configuration; or hand in an `ssl.SSLContext` directly)
- Wallet-based mutual TLS (Oracle / ADB connection wallet): pass
  `wallet_location="/path/to/wallet"` (with `wallet_password=...` for a
  password-protected `ewallet.p12`, or none for an auto-login
  `ewallet.pem`) and, optionally, `dsn="mydb_high"` to resolve the
  host / port / service and the server-certificate DN from the wallet's
  `tnsnames.ora` / `sqlnet.ora` (`SSL_SERVER_DN_MATCH` is enforced after
  the handshake). What the alias names wins over `host` / `port` /
  `service_name` passed beside it, as in python-oracledb. Needs the `wallet` extra — `pip install seerdb[wallet]`
  — which pulls in `cryptography` for the X.509 / PKCS#12 decode
- Native network encryption (Advanced Networking / ANO): when the server sets
  `SQLNET.ENCRYPTION_SERVER` and/or `SQLNET.CRYPTO_CHECKSUM_SERVER`, the
  connection negotiates a cipher and data-integrity algorithm at connect time
  and transparently encrypts every packet — AES (128 / 192 / 256-bit CBC) plus
  an SHA-2 MAC, or the legacy MD5 / SHA1 checksums a server may still ask for
  (#2866) — using pycryptodome, no extra dependency. Negotiated and
  validated live against a 26ai server that *requires* AES256 + SHA256. Sync
  and async
- Session time zone: the login sets the session's zone as OCI does, from
  `ORA_SDTZ` or the client's own, 9i included, so `SESSIONTIMEZONE` and
  `CURRENT_TIMESTAMP` follow the client (#2764, #2765)
- Negotiation cache (opt-in): pass `negotiation_cache=True` to remember a
  server's field-version protocol negotiation (keyed by host / port / service)
  so reconnects to the same target skip the bare-protocol probe round trip;
  a stale entry is detected and transparently retried from scratch
- DML rowcount and full server error messages: `cursor.rowcount`
  reflects the rows affected by `INSERT` / `UPDATE` / `DELETE` (read
  from the OER block); `DatabaseError(code=NNN)` carries the full
  `"ORA-NNNNN: ..."` text the server sent, not just the numeric code
- Follow-up `TTI_FETCH` flow for result sets larger than a single
  server response — `OracleConnect.execute` automatically drains the
  cursor when the EXEC OER signals `call_status = 1`
- Arrow / DataFrame bulk fetch: `cur.fetch_df_all()` returns the result
  set as a `pyarrow.Table`, `cur.fetch_df_batches(size=N)` yields it as
  record batches (column types derived from the describe, so a NUMBER /
  Decimal column lands as the right Arrow type without inference). Sync
  and async
- Arrow / DataFrame load: `cur.executemany(sql, df)` takes any object with
  the Arrow PyCapsule interface (pyarrow, pandas, polars) as its rows,
  column *i* binding placeholder *i + 1* with the type its Arrow type maps
  to, one array execute per record batch. Sync and async
- LOB objects: a SELECT of a CLOB / BLOB returns a `LOB` you can
  `read(offset, amount)`, `size()`, `write(value, offset)`, `trim()`,
  `open()` / `close()` / `isopen()` and `getchunksize()` — sync, and the
  same set prefixed `a` on an async cursor. NULL LOBs come back as
  `None`. **Mutating one needs its row locked** (`SELECT ... FOR UPDATE`,
  or an uncommitted INSERT in the same transaction), as Oracle requires;
  otherwise the server answers `ORA-22920`
- `fetch_lobs=False` on `connect()` restores value semantics: CLOB /
  BLOB columns materialise to `str` / `bytes` of any size, with
  `EMPTY_CLOB()` / `EMPTY_BLOB()` as `""` / `b""`. The default is `True`,
  matching python-oracledb
- Output type handlers: `outputtypehandler` on the connection or the cursor
  (the cursor's wins), called once per column with its `FetchInfo` (or with
  the older six arguments), returning `None` or a `cursor.var()`. The variable's
  type converts the column — a NUMBER to `str` / `float` / `Decimal`, a DATE
  to `str`, a CLOB to `str`, a BLOB to `bytes` and so on, refusing the
  conversions python-oracledb refuses — and its `outconverter` is applied to
  each value (to NULL too with `convert_nulls=True`). `cursor.var()` takes
  `arraysize`, `inconverter`, `outconverter` and `convert_nulls`. The
  conversions are made client-side, on the value as fetched. Sync and async
- Input type handlers: `inputtypehandler` on the connection or the cursor
  (the cursor's wins), called with `(cursor, value, num_elements)` for each
  bind value that isn't already a variable or declared by `setinputsizes()`.
  It returns `None` or a `cursor.var()`, which then binds that value: its
  `inconverter` turns, say, an application object into a string, and the
  result must fit the variable's type. An `executemany` calls it once per bind
  position, with the first row's value and the row count, and every row goes
  through the variable it returned. seerdb calls it at each execute, where
  python-oracledb skips a re-execute of the same statement with values of the
  same types. Sync and async
- `fetch_decimals`: `execute(..., fetch_decimals=True)` or
  `seerdb.defaults.fetch_decimals = True` fetches every NUMBER as
  `decimal.Decimal`, whole values included
- `seerdb.defaults`: `arraysize`, `prefetchrows`, `fetch_lobs`,
  `fetch_decimals`, `stmtcachesize`, `config_dir` and the session identity
  (`program`, `machine`, `osuser`, `terminal`, `driver_name`), the values a
  connection or cursor starts from when none is passed, as in python-oracledb
- BFILE read: SELECT of a `BFILENAME(...)` / BFILE column round-trips
  the external file contents as `bytes`, read natively over
  `TTI_LOBOPS` (`FILE_OPEN` → `READ` → `FILE_CLOSE`). The only
  privilege the user needs is READ on the relevant DIRECTORY object —
  no server-side PL/SQL helper or CREATE PROCEDURE is installed
- Transaction control (commit, rollback, ping); sessionless transactions
  (start / suspend / resume by transaction id); Transaction Guard's logical
  transaction id (`ltxid`)
- End-to-end application tracing: `connection.module` / `action` /
  `client_identifier` / `clientinfo` / `dbop` flow to the server for
  monitoring (V$SESSION etc.). 10g and later; `dbop` from 12c; on 9i,
  `client_identifier` alone
- Multiple character set support, including the national charset: bind
  full Unicode through `DB_TYPE_NVARCHAR` / `DB_TYPE_NCHAR` regardless of
  the database charset, and read NVARCHAR2 / NCHAR / NCLOB back as `str`
- Cursor caching for DML: repeat `execute()` of the same INSERT /
  UPDATE / DELETE reuses the server-side cursor handle and skips
  the parse step. Cache size capped at 32 entries per connection
  (LRU eviction)
- Connection pool: `seerdb.create_pool(host=..., user=...,
  password=..., service_name=..., min=2, max=10)` returns a
  thread-safe pool of warm authenticated connections. `pool.acquire()`
  returns the connection, which `pool.release(conn)`, `conn.close()` or
  leaving a `with pool.acquire() as conn:` block hands back (async:
  `await pool.acquire()` or `async with`). Idle
  connections health-check on next acquire (`ping_interval`).
  `getmode` / `wait_timeout` choose what `acquire()` does at `max`;
  `max_lifetime_session` and `max_idle_session` retire old and idle
  connections. `timeout` is how long `acquire()` waits, not
  python-oracledb's idle timeout. `pool.reconfigure()` changes any
  of these, and the pool's size, while it is in use.
  `session_callback` sets each connection up the first time it is
  handed out. A pool created with `pool_alias` is found again by
  `seerdb.get_pool()`, and `seerdb.connect(pool_alias=...)` takes a
  connection from it that `close()` hands back
- Async (asyncio) API: `await seerdb.connect_async(...)` returns
  an `AsyncOracleConnect`; `conn.cursor()` returns an
  `AsyncCursor` with `await cur.execute(...)`, `await cur.fetchone()`,
  `async for row in cur` iteration, and `async with` context
  managers. LOB cells (CLOB / BLOB / BFILE) auto-resolve through
  `await lob.aread()` exactly like the sync path. Async pool
  via `await seerdb.create_pool_async(...)` with the same
  `acquire/release/idle health-check` semantics as the sync `Pool`.
  Shares the protocol code with the sync APIs; the duplication is
  just the I/O layer
- SODA (Simple Oracle Document Access), 18c+: `conn.getSodaDatabase()`
  returns a `SodaDatabase` for JSON document collections —
  `createCollection` / `openCollection` / `getCollectionNames`, document
  `insertOne` / `insertOneAndGet` / `insertMany`, upsert `save` /
  `saveAndGet`, query-by-example
  `find().filter(...).getDocuments()` / `getOne()` / `count()` /
  `skip` / `limit` and streaming `getCursor()`,
  `replaceOne` / `replaceOneAndGet` / `remove`, and
  `createIndex` / `dropIndex` / `getDataGuide`. Built on `DBMS_SODA`.
  Sync and async

## Design goals & non-goals

seerdb is **pure Python by design** — no C extensions, no build step, no
compiler, and no Oracle Instant Client. It installs anywhere CPython runs
(`pip install`, no per-platform wheels), the whole package is type-annotated and
mypy-checked in CI, and the source stays easy to read, audit, and contribute to.

Staying pure Python is a deliberate **non-goal to add Cython or native
extensions**: they would trade that portability and readability for speed the
project does not need today. If a hot path ever warrants it, the plan is to
profile with the benchmark harness (#166) and optimize the Python — or ship an
*optional* accelerator with a pure-Python fallback — never a hard C dependency.

## Compatibility

**Oracle 9i.** `RETURNING ... INTO` works, though not the way it does on 10g+.
The 9i server rejects the clause in the modern request form (`ORA-00439`), so
the driver rewrites the statement into an anonymous PL/SQL block, where the
`INTO` targets are ordinary OUT binds — a form 9i has always supported. This is
transparent: pass a `var()` as you would anywhere else, `getvalue()` returns a
list just as it does on 10g+ (`[]` when nothing matched), and `cursor.rowcount`
reports the rows the statement touched.

Two limits follow from running as a block. Multi-row `RETURNING` into scalar
binds raises `ORA-01422`, exactly as on a current server, and there is no
`BULK COLLECT` or `executemany()` with `RETURNING`: 9i has array DML, but not
for a block, and 8i has none. A *quoted* bind name (`:"my bind"`) works too:
the server rejects a quoted placeholder inside a PL/SQL block, so the driver
gives it an unquoted name of its own in the block.

**Oracle 8i.** The same rewrite serves `RETURNING ... INTO` here too. It also
settles an older failure mode: sent in the native form, a *failing* RETURNING
left 8i mid-protocol and the next statement died with `ORA-00600`. Inside a
block the same failure is an ordinary PL/SQL error — the statement raises
`ORA-00001` and the session stays usable.

`DatabaseError.offset` is read from the position in 8i's status, as OCI 9.2
reads it there (#2842); 9i reports it too.

The driver negotiates the wire dialect per connection, so a single build speaks
to every supported server — from Oracle **8i (8.1.7) through 26ai**:

| Oracle Database | Status | Notes |
| --- | --- | --- |
| 26ai | ✅ supported | validated live (auth, native encryption, queries). The `free:latest` "26ai" image advertises TTC field version 27; the driver negotiates it down to 24 and runs the full 23ai surface. Its engine reports release `23.26.2`, of the 23ai lineage, so it shares the 23ai row's feature set. Fv-25–27 additions are unexplored ([#458](https://github.com/seerdb/seerdb/issues/458)) |
| 23ai | ✅ supported | fast-auth login at field version 24; JSON / OSON, native `BOOLEAN`, `VECTOR` (dense + sparse), column annotations |
| 21c | ✅ supported | |
| 19c · 18c · 12c | ✅ supported | same 12c+ wire protocol as 21c |
| 11g (11.2) | ✅ supported | primary reference tier; OCI 11.2's native form is an experimental opt-in (`oall8=True`) — see the matrix note |
| 11g (11.1) | ✅ supported | the same surface as 11.2 but editions, in the thin form by default and in OCI 11.2's native form with `oall8=True` or on a pooled session, at 11.1's own widths (#3027). Validated on 11.1.0.6 |
| 10g (10.2) | ✅ supported | OCI 11.2's native form is an experimental opt-in (`oall8=True`) — see the matrix note |
| 9i (9.2) | ✅ common surface | the thin `OALL8` that JDBC thin 11.2 speaks to 9.2, by default — see the matrix note; the legacy field-version-2 (`TTI_ALL7`) dialect with `thin_oall8=False`, and the native `OALL8` dialect an experimental opt-in (`oall8=True`) |
| 8i (8.1.7) | ✅ common surface | the 9.2-era `OALL8` dialect; the oldest and most limited tier — see the matrix note. 8.1.7 is the floor (Oracle 8.0 is unsupported) |

CI runs the offline suite on Python 3.10–3.14 and the integration suite against
live 11g, 18c, 21c and 23ai, and 23ai at 12.1 compatibility; 11.1, 10g, 9i and 8i
are validated locally, and 12c–19c share the 12c+ protocol the 18c and 21c tiers
exercise.

## Feature matrix

| Area | Support |
| --- | --- |
| **DB-API 2.0** — `connect`, cursors, `execute` / `executemany`, `fetchone` / `fetchmany` / `fetchall`, `description`, `rowcount`, iteration, context managers, PEP 249 exception hierarchy | ✅ |
| **Bind variables** — positional & named (`:name`, or `:"name"` for a name the plain form cannot express), all scalar types, `None` | ✅ |
| **Scalar types** — NUMBER, VARCHAR2 / CHAR / NVARCHAR2 / NCHAR, DATE, TIMESTAMP [WITH [LOCAL] TIME ZONE], INTERVAL DAY-SECOND / YEAR-MONTH, RAW, BINARY_FLOAT / BINARY_DOUBLE, ROWID / UROWID | ✅ |
| **LONG / LONG RAW** | ✅ |
| **LOBs** — CLOB, NCLOB, BLOB, BFILE read; large `str` / `bytes` → CLOB / BLOB binds (streamed past the ~32 KiB inline limit) | ✅ |
| **23ai types** — JSON / OSON, `BOOLEAN`, `VECTOR` (dense + sparse) | ✅ |
| **23ai column annotations** — `cursor.annotations` (per-column `{name: value}` maps), via fast-auth at field version 24 | ✅ |
| **PL/SQL** — anonymous blocks, `callproc`, `callfunc`, OUT / IN OUT binds, REF CURSOR OUT, `BOOLEAN` binds (12.1+) | ✅ |
| **Transactions** — commit, rollback, autocommit, ping; Transaction Guard's logical transaction id (`ltxid`, 12.1 and later, on a service with `COMMIT_OUTCOME` on) | ✅ |
| **Array DML** — `executemany`, `getbatcherrors`, `getarraydmlrowcounts` (12.1+) | ✅ |
| **Result handling** — large-result `TTI_FETCH` drain, server-side scrollable cursors (`scroll()`, with a client-buffered fallback), `rowfactory`, `lastrowid` | ✅ |
| **Statement validation** — `cursor.parse()` parses a statement on the server without running it (9i over thin OALL8, 10g+, and a pooled 11g session) | ✅ |
| **Arrow / DataFrame fetch** — `cursor.fetch_df_all` / `fetch_df_batches` (pyarrow `Table` / record batches) | ✅ |
| **Arrow / DataFrame load** — `cursor.executemany(sql, df)` from any Arrow PyCapsule object | ✅ |
| **SODA** — document store over `DBMS_SODA`: collections, documents, query-by-example (with streaming), insert / read / upsert / update / delete / bulk, indexing + data guide (18c+) | ✅ |
| **Connection** — pool (warm sessions + idle health-check), statement cache, `changepassword`, `is_healthy()` with no round trip, `transaction_in_progress` (8i, 9i over thin OALL8 or with `oall8=True`, and 10g+), `max_identifier_length` and `instance_name` from the login reply, TLS, wallet mTLS, DRCP (`server_type='pooled'`, with `cclass` / `purity`; a DRCP pool generates its own class, as in python-oracledb), and its implicit connection pooling (`pool_boundary`), proxy auth, an opt-in negotiation cache that skips a round trip on fast-auth reconnects; `instance_name` (a parameter, the Easy Connect `/service/instance` form, or `INSTANCE_NAME`), `expire_time` (TCP keepalive), `dsn` as an Easy Connect string, a connect descriptor (with address failover) or a `tnsnames.ora` alias, IPv6, TCPS through an HTTPS proxy, and with the service as the TLS server name (`use_sni`); `ws://` / `wss://` to a Mirror's WebSocket listener (a seerdb extension, the `ws` extra) | ✅ |
| **Authentication** — O3LOGON (8i / 9i) and O5LOGON (10g+, 128 / 192 / 256-bit), a legacy-verifier account on 12.1+ where the server allows it; Kerberos (`externalauth=True`, the `kerberos` extra); token-based auth — OAuth2 (bare JWT) and OCI IAM (signed) for Autonomous Database | ✅ |
| **Native network encryption** — Advanced Networking (ANO): AES-CBC encryption + SHA-2 (or the legacy MD5 / SHA1) data-integrity negotiated at connect, for a server with `SQLNET.ENCRYPTION_SERVER` / `CRYPTO_CHECKSUM_SERVER` set | ✅ |
| **Advanced Queuing (AQ)** — enqueue / dequeue over `DBMS_AQ`, including JSON payloads; RAW and object queues on 8i to 11g in every form | ✅ |
| **Implicit result sets** — `DBMS_SQL.RETURN_RESULT` (`getimplicitresults`) | ✅ |
| **Two-phase commit / XA** — `tpc_begin` / `tpc_prepare` / `tpc_commit` / `tpc_rollback` with an `Xid`; `tpc_recover` lists in-doubt branches (needs SELECT on `DBA_PENDING_TRANSACTIONS`); `tpc_forget` is refused, as in python-oracledb's thin mode. `internal_name` / `external_name` go with each switch from 11.1 on. Every server, 8i included, in each form; on 8i and 9i, open the connection with `xa=True` | ✅ |
| **Direct path load** — `direct_path_load(schema, table, columns, data, batch_size=...)` streams rows, or a DataFrame, into a table without SQL, as in python-oracledb's thin mode: committed when the load finishes, nothing kept if it fails. 12c and later | ✅ |
| **Dynamic SQL helpers** — `enquote_literal`, `enquote_name`, `is_simple_sql_name`, as in python-oracledb 4.0 | ✅ |
| **Request pipelining** — `create_pipeline()` batches operations into one round trip (23ai) | ✅ |
| **Async** — full `asyncio` API (connection, cursor, pool) at parity with the sync API | ✅ |
| **Character sets** — AL32UTF8 and others; national-charset (`DB_TYPE_NVARCHAR` / `NCHAR`) binds | ✅ |
| **Continuous Query Notification (CQN) and AQ notifications** — `subscribe(client_initiated=True, ...)`, `registerquery`, `unsubscribe`, as in python-oracledb's thin mode: client-initiated only; on a sync connection; AQ on a sharded queue. 12c and later | ✅ |
| Sharding keys | ❌ not supported — a thick-only (OCI) capability absent from the thin protocol; `shardingkey=` / `supershardingkey=` are accepted but raise `NotSupportedError`, matching the thin reference |

Most of the above works across every supported server version; a few features
are inherently version-scoped: the **23ai types** need 23ai (`VECTOR` /
`BOOLEAN`) or 21c+ (JSON), **SODA** needs 18c+, and **array DML** needs 12.1+.

**Oracle 9i**, in every form (the default thin OALL8 below, the legacy
field-version-2 / `TTI_ALL7` compact form, and the native one), runs the common
surface — DB-API, scalar and national-charset binds, DATE / TIMESTAMP / INTERVAL,
RAW, LONG / LONG RAW, LOB reads, DML, PL/SQL blocks with IN / OUT / IN OUT binds,
transactions, and the full async API — and much of what later versions add:
array DML (`executemany`, with `batcherrors`), REF CURSOR OUT binds and nested
`CURSOR()` columns, CLOB / BLOB OUT binds and LOBs returned by `RETURNING`,
LOB objects (read, write, trim, size, open / close), object
types fetched as `DbObject`s and bound IN and OUT, REF binds, the cursor cache, `DatabaseError.offset`,
`cursor.warning` and `cursor.bind_directions`. It lacks `BINARY_FLOAT` /
`BINARY_DOUBLE`, a plain bind past 4000 bytes (declare a LONG / LONG RAW
column's value `DB_TYPE_LONG` / `DB_TYPE_LONG_RAW`, and write a CLOB / BLOB
through its locator; in a PL/SQL block a value past 32512 bytes goes as a
temporary LOB), array DML with `RETURNING`, an open cursor bound IN to a
REF CURSOR parameter (9.2 and 8.1.7 answer OCI 9.2's own ORA-01001, so it is
refused up front). Its DB charset also can't store text it doesn't cover, so use
`DB_TYPE_NVARCHAR` / `NCHAR` for full Unicode there rather than a plain `str`
bind.

**Experimental: the native 9i dialect** (`connect(..., oall8=True)`, also on
`connect_async`). Instead of thin OALL8, seerdb logs in and talks to 9i as
a native 9.2 OCI client does: the 64-bit `OALL8` form, on the same call sequence
as 8i. Over the 9.2 bed it passes the integration suite like the default path
does, with these differences:
- **Its cursor cache re-executes a reusable DML by its cursor**, as OCI 9.2
  does, with no SQL sent again (#2536).
- **It binds PL/SQL associative arrays** (`arrayvar`) in a block, as OCI 9.2
  does; the compact form refuses them.
- **It enqueues and dequeues** on a RAW or an object queue (`connection.queue()`),
  as OCI 9.2 does; the compact form refuses AQ (#2805).
- **Only the 8-byte O3LOGON key.** The 16-byte variant native sqlplus gets is not
  supported.
- **9.2's own answers can differ.** A bare `CONNECT BY LEVEL` on `dual` returns
  one row, as it does to sqlplus 9.2. Wrap it in `SELECT * FROM (...)` to get
  every row.
- **Validated on 9.2.0.4 only.**

It stays an opt-in: the client has to choose the dialect before the server
identifies its version (#799).

**9i's default form: thin OALL8** (#2768). seerdb talks to 9.2 as JDBC thin
11.2 does: it sends that driver's capabilities, logs in as the compact form
does, and then speaks the thin OALL8 that 10g and 11g take. Over the 9.2 bed it
passes more of the integration suite than either other form (678 tests, the
compact form 660, the native 671). `connect(..., thin_oall8=False)` keeps the
compact form, the default before. Its differences from the compact form:
- **`connection.transaction_in_progress`** answers, from each reply's call status.
- **It enqueues and dequeues** on a RAW or an object queue (`connection.queue()`),
  as JDBC thin 11.2 does to 9.2 (#2805).
- **It binds PL/SQL associative arrays** (`arrayvar`).
- **`cursor.parse()`** parses without running the statement.
- **It makes temporary LOBs** (`createlob()`, a large value bound into PL/SQL)
  and binds LOBs IN, OUT and IN OUT, LOB Vars included, in 9.2's own LOBOPS
  form, as JDBC thin 11.2 makes them there (#2803). A REF binds as on thin 10g
  (#2806).
- **Scrollable cursors scroll on the server** (#2809).
- **`client_identifier`** is set by ojdbc14's `dbms_session.set_identifier`
  call ahead of the next statement, as on the compact form: JDBC thin 11.2
  sends 9.2 none.
- **It can be the default** because seerdb picks it after the server's PRO
  reply has named 9.2, unlike the native form (#799).
- **Validated on 9.2.0.4 only.** The other servers ignore `thin_oall8`.

**Experimental: 11g's native form on a dedicated session** (the same
`oall8=True`). A pooled 11g session always speaks OCI 11.2's native form, the
only one 11g's pool serves (#2466), to 11.1 at 11.1's widths (#3027); with the flag a dedicated 11g session does
too, in place of the converted form, which stays the default. The converted
form makes temporary LOBs on 10g and 11g (`createlob()`, a large value bound
into PL/SQL) and binds LOBs IN and OUT, LOB Vars included, in JDBC thin 11.2's
form (#2803). The native form caches a reusable DML's cursor and
re-executes it as OCI 11.2 does (#2536). A pooled session keeps no cache, since
the server session behind it can change between calls, so a repeated statement
is parsed again: about 0.3 ms an execute on the 11g bed.

**Experimental: the native form on 10g** (the same `oall8=True`). OCI 11.2's
native form at 10.2's widths, in place of the converted form (#2518). It serves
what the native form serves on 11g. Validated on
10.2.0.5 only. Object, collection and associative-array binds and a REF CURSOR bound IN
need no flag on 10g or 11g: the converted form binds them too (#2704, #2706,
#2806). Both native forms, and a pooled 11g session, enqueue and dequeue on a
RAW or an object queue (`connection.queue()`), as OCI 11.2 does (#2805).

The flag is ignored on other tiers.

**Oracle 8i** (8.1.7, the 9.2-era `OALL8` dialect) is the oldest and most limited
tier. It runs connect (`O3LOGON`), SELECT, single-row DML / DDL, PL/SQL blocks
with IN / OUT binds, REF CURSOR OUT binds and `CURSOR()` columns, object and
collection columns and binds, IN and OUT, as `DbObject`s, REF columns and binds,
PL/SQL associative-array binds (`arrayvar`) in a block, CLOB / BLOB columns as
LOB objects with their calls (read, write, trim, size, open and close, and a
BFILE's `fileexists()`, as OCI 9.2 makes them; `fetch_lobs=False` reads the
content at fetch time, #2804), native BFILE reads, temporary LOBs (`createlob()`,
a block value past 32512 bytes, a LOB Var holding text or bytes), as OCI 9.2
makes them on 8.1.7 (#2803), a fetched CLOB, BLOB or BFILE bound back IN by its
locator (#2803), CLOB / BLOB OUT binds and `RETURNING` (their value
is the text or bytes), LONG / LONG RAW, ROWID / UROWID, AQ on a RAW or an object
queue as OCI 9.2 enqueues and dequeues (no dequeue condition, which 8.1.7 lacks;
#2805), `cursor.warning` for an object that compiled with errors,
`cursor.bind_directions` for a block, `DatabaseError.offset` (#2804), and
transactions — sync and async. It caches a reusable DML's cursor and
re-executes it by id, as OCI 9.2 does (#2804), and
runs no array DML: `executemany()` is refused. 8i has no `SYS_REFCURSOR`: declare a package's `REF CURSOR` type. On top of the 9i gaps above it predates
`TIMESTAMP` and `INTERVAL` (only `DATE`), the AL16UTF16 national charset
(`WE8ISO8859P1` only), and returns a single row for `CONNECT BY LEVEL`. Oracle
**8.0** (pre-8i) is out of scope — 8.1.7 is the floor.

### Intentional differences from python-oracledb

seerdb matches oracledb's **types** — `cursor.description` type codes are the
same `DB_TYPE_*` objects, with the same `precision` / `scale` / `display_size` /
`internal_size` semantics — but is deliberately more forgiving about bind
**parameters**, where its behaviour is the saner default:

- a **positional** list may supply a single value for a repeated placeholder —
  `cur.execute("… :x … :x …", [v])` reuses `v` for every `:x`; oracledb requires
  one value per textual occurrence and raises otherwise.
- **extra keys** in a named-bind dict are ignored rather than rejected.

In both cases the bind values that reach the server are identical to a strict
call; seerdb just doesn't second-guess the count. Pass exactly the binds the
statement uses if you want oracledb's stricter validation.

A **server-side scrollable cursor** (`conn.cursor(scrollable=True)`, 10g+) also
treats scrolling *past the last row* like `file.seek()` past EOF — the next
`fetchone()` returns `None` and a later in-range `scroll()` repositions back —
rather than raising `IndexError`. That lets a `relative` scroll into an unknown
position return `None` instead of forcing a try/except. (A target before the
first row still raises `IndexError`, and the buffered non-scrollable path raises
for out-of-range in either direction, matching PEP 249 / oracledb.)

A **NUMBER** is fetched as an `int` when it is whole and a `decimal.Decimal`
otherwise, never as python-oracledb's `float`, so no digit is lost on the way.
`fetch_decimals=True` makes every NUMBER a `Decimal`, as it does there. An output
type handler converts the value seerdb fetched, so the same holds through one: a
`cursor.var(int)` or `cursor.var(seerdb.NUMBER)` keeps a fractional NUMBER a
`Decimal`, and a `cursor.var(Decimal)` gives a `Decimal` for a BINARY_DOUBLE or a
string column too, where python-oracledb hands back a `float`. A `TIMESTAMP WITH
TIME ZONE` fetched as `str` keeps its offset, as seerdb's datetime for it does.

A **`TIMESTAMP WITH LOCAL TIME ZONE`** value is fetched as the session's wall
clock, as OCI (python-oracledb's thick mode, sqlplus) hands it out: the server
sends it in the database's zone, and seerdb shifts it to `SESSIONTIMEZONE`, a
region's daylight saving time following the date. The same goes for an OUT or
RETURNING bind, an object's attribute and a collection's element. A value bound
IN is the instant in the database's zone, unshifted, as with OCI.
python-oracledb's thin mode returns the database's wall clock. The two zones are
read with one query the first time a session meets such a value, and again after
an `ALTER SESSION SET TIME_ZONE` the session runs; a zone a logon trigger or
PL/SQL changes goes unseen until then.

A **CLOB / BLOB** an output type handler wants as `str` / `bytes` is read
through the LOB it arrives as, where python-oracledb has the server redefine the
column and send it inline. The values are the same; it costs a read per LOB. A
JSON or VECTOR column can't be converted by a handler yet.

An **`executemany` from a DataFrame** in several record batches reports the
`rowcount` of all of them, and numbers its batch errors from the frame's first
row; python-oracledb's `rowcount` is the last batch's alone.

A **`pool_boundary`** that is neither `statement` nor `transaction` raises
`ProgrammingError` before connecting, as a bad `server_type` does in both
drivers; python-oracledb sends it on as given, and a pooled server refuses it
(ORA-24545).

(Oracle's `'' == NULL` rule applies to LOBs as to strings, so an empty-string /
empty-bytes bind stores — and reads back — as `None`.)

## Requirements

Core (installed automatically):

- Python >= 3.10
- [pycryptodome](https://pypi.org/project/pycryptodome/) — login/auth crypto
  (O3LOGON / O5LOGON) and the AES + SHA-2 of native network encryption (ANO)
- [tzdata](https://pypi.org/project/tzdata/) — IANA time-zone database for
  named-region `TIMESTAMP WITH TIME ZONE` values (a no-op where the OS ships
  system zoneinfo)
- [pyarrow](https://pypi.org/project/pyarrow/) — backs the Arrow / DataFrame
  bulk fetch (`cursor.fetch_df_all` / `fetch_df_batches`)

Optional — [cryptography](https://pypi.org/project/cryptography/), needed by
two features that pycryptodome can't cover, and
[gssapi](https://pypi.org/project/gssapi/) for Kerberos. Each is imported
lazily, so the core install stays lean and `import seerdb` works without them;
install the matching extra only if you use the feature:

- `pip install "seerdb[token]"` — **token-based auth** (`access_token=`): OAuth2 /
  OCI IAM sign the auth header with RSA-SHA256.
- `pip install "seerdb[wallet]"` — **wallet mutual TLS**: decoding an Oracle / ADB
  wallet (X.509 / PKCS#12).
- `pip install "seerdb[kerberos]"` — **Kerberos login** (`externalauth=True`):
  the ticket from your Kerberos credential cache, through GSS-API.

## Installation

```
pip install .
```

## Quick start

```python
import seerdb

with seerdb.connect(host="dbhost", port=1521, user="scott",
                    password="tiger", service_name="MYDB") as conn:
    with conn.cursor() as cur:
        cur.execute(
            "SELECT id, name FROM employees WHERE dept = :dept ORDER BY id",
            {"dept": "ENG"},
        )
        for row in cur:
            print(row)
```

An Easy Connect string works too, as in python-oracledb:
`seerdb.connect(user="scott", password="tiger", dsn="dbhost:1521/MYDB")`.
The form is `[user[/password]@][//]host[:port][/service_name]`; the port
defaults to 1521, and the DSN wins over `host` / `port` / `service_name` passed
beside it. A connect descriptor works as well
(`dsn="(DESCRIPTION=(ADDRESS=(PROTOCOL=TCP)(HOST=dbhost)(PORT=1521))(CONNECT_DATA=(SERVICE_NAME=MYDB)))"`).
With several addresses (`ADDRESS`es, `ADDRESS_LIST`s, a `DESCRIPTION_LIST`)
they are tried as python-oracledb tries them: in order, the next when the TCP
connect fails or the listener refuses; only the first with `FAILOVER=OFF`;
shuffled with `LOAD_BALANCE=ON`; the whole list again `RETRY_COUNT` times,
`RETRY_DELAY` seconds apart. A `FAILOVER` or `LOAD_BALANCE` on any level applies
to the whole list, coarser than Oracle Net's per-list nesting.
So does a `tnsnames.ora` alias (`dsn="mydb"`), read from `config_dir=`, else
`TNS_ADMIN`, else `$ORACLE_HOME/network/admin`, with `IFILE` includes followed;
`config_dir` is taken as a wallet location only when it holds `ewallet.pem` or
`ewallet.p12`. A `tcps://` prefix, or `PROTOCOL=TCPS` in a descriptor or
alias, turns TLS on as `ssl=True` does; an `ssl=` configuration passed beside it
is kept. A TCPS address can be reached through an HTTPS proxy, as with
python-oracledb: `https_proxy` / `https_proxy_port` as arguments, as `?`
parameters or as `HTTPS_PROXY` / `HTTPS_PROXY_PORT` in a descriptor `ADDRESS`
open an HTTP `CONNECT` tunnel, and TLS then verifies the database server through
it; a proxy beside a plain TCP address is not used. A `:server_type` suffix (`dbhost/MYDB:pooled`) or `(SERVER=...)` in a
descriptor sets `server_type`, which `connect()` also takes: `dedicated`,
`shared` or `pooled`, the last asking for DRCP (`cclass` and `purity` only label
the session, as in python-oracledb). `pool_boundary` (`statement` or
`transaction`; an argument, `?pool_boundary=` or `(POOL_BOUNDARY=...)`) asks a
23ai DRCP pool for implicit connection pooling, where the server takes the
session back at each boundary; an older server and a dedicated one ignore it.
Another value is refused with `ProgrammingError` before connecting, where
python-oracledb sends it on and a pooled server refuses it (ORA-24545). Oracle 11g's pool serves only clients in
OCI's native form, which seerdb speaks for a pooled 11g connection. There it
runs queries, DML, DDL, `commit` and `rollback` and PL/SQL blocks, with
scalar IN, OUT and IN OUT binds and values of any size into LOB and LONG
columns, so far (with `lastrowid`, `callproc` /
`callfunc`, array DML with batch errors and `transaction_in_progress`, and no
statement cache), and CLOB, NCLOB and BLOB columns, read whole or as LOB
objects, with their size, write, trim, open and close, temporary LOBs
(`createlob()`) and LOB binds IN, OUT and IN OUT, LONG and LONG RAW
columns, REF CURSOR OUT binds and an open cursor bound IN to a PL/SQL block,
`CURSOR()` columns, BFILE columns and a fetched BFILE bound IN, object and
collection columns (XMLType among them) and an object or a collection bound IN,
OUT and IN OUT, server-side scrollable cursors, a
DML's RETURNING, an array DML's too, AQ on a RAW or an object queue, `ping()`,
`cursor.parse()` and
application contexts; `changepassword()` is refused with `NotSupportedError`,
because the server refuses a password change on a DRCP session (ORA-56609). A
descriptor parameter seerdb does not act on yet (`SDU`, `SECURITY`, …) is
refused with `NotSupportedError` for now. Of Easy Connect's `?` parameters, `sdu`, `pool_connection_class`
(`cclass`), `pool_purity` (`new` / `self`), `transport_connect_timeout`
(seconds, or `ms` / `sec` / `min`; it sets `timeout`, which also bounds the
login), `retry_count` / `retry_delay`, `https_proxy` / `https_proxy_port` and `pool_boundary` are read and win over the arguments beside them; any other is refused by
name, where python-oracledb ignores the ones it does not know. python-oracledb
ignores descriptor parameters it does not know; seerdb refuses them by name.

## Quick start (async)

```python
import asyncio
import seerdb


async def main():
    async with await seerdb.connect_async(
        host="dbhost", port=1521, user="scott",
        password="tiger", service_name="MYDB",
    ) as conn:
        async with conn.cursor() as cur:
            await cur.execute(
                "SELECT id, name FROM employees WHERE dept = :dept ORDER BY id",
                {"dept": "ENG"},
            )
            async for row in cur:
                print(row)


asyncio.run(main())
```

A connection pool keeps authenticated sessions warm. Sync:

```python
pool = seerdb.create_pool(host="dbhost", user="scott",
                          password="tiger", service_name="MYDB",
                          min=2, max=10)
with pool.acquire() as conn:
    ...
pool.close()
```

Async:

```python
pool = await seerdb.create_pool_async(host="dbhost", user="scott",
                                       password="tiger", service_name="MYDB",
                                       min=2, max=10)
async with pool.acquire() as conn:
    ...
await pool.close()
```

## Running tests

The default test suite is offline (encoders, crypto, packet round-trips):

```
python3 -m unittest discover -v tests/
```

A second suite of **integration tests** exercises type coercion and the
Cursor API against a real database. They are skipped unless connection
parameters are exported in the environment:

```
export SEERDB_TEST_USER=pyo
export SEERDB_TEST_PASSWORD=pyo123
export SEERDB_TEST_HOST=127.0.0.1          # optional, default 127.0.0.1
export SEERDB_TEST_PORT=1521               # optional, default 1521
export SEERDB_TEST_SERVICE=XE              # optional, default XE
python3 -m unittest discover -v tests/
```

The user only needs `CREATE SESSION` and `CREATE TABLE` privileges plus
a writable tablespace. Each test creates and drops its own scratch
table.

> **Connect-rate note.** Oracle XE rate-limits very rapid new connections
> at the listener (issue #7). The suite opens a fresh connection per test,
> so it keeps a small pre-connect pause (default 50&nbsp;ms, override with
> `SEERDB_TEST_CONNECT_DELAY`) to stay under that limit; the `Pool`
> (issue #6) avoids it entirely by keeping connections warm. At the default
> pace the suite runs clean.
>
> Earlier this surfaced as a `ORA-01013` ("user requested cancel") flake
> roughly one run in five: a mid-session cancel (from the throttle or an
> errored call) tripped the driver's break/reset handling, desynced the
> connection and cascaded into many failures. That driver bug was fixed in
> issue #45, so the default-pace suite is now reliably green. Only running
> with *no* pre-connect pause at all still trips the raw listener throttle,
> which now shows up as dropped connections rather than `ORA-01013`.

A third, opt-in suite exercises **wallet-based mutual TLS** against a real
TCPS (TLS) Oracle listener. It is skipped unless `SEERDB_WALLET_LIVE` is
set; [`docs/wallet_mtls_live_testing.md`](docs/wallet_mtls_live_testing.md)
walks through standing up a self-hosted 23ai Free + TCPS test bed (reusing
the committed fixture wallet) and running `tests/test_wallet_live.py`.

## Debug logging

seerdb logs through the standard `logging` module and emits nothing by
default. Turning on `DEBUG` traces the login/handshake negotiation, and —
the part that is hard to reconstruct any other way — the per-value row
codec and the Mirror's statement dispatch:

```python
import logging
logging.basicConfig(level=logging.DEBUG)
```

Narrow it to what you are chasing, because the row lines are per column
per row:

| logger | what it traces |
| --- | --- |
| `seerdb.client.connection` | login, protocol negotiation, encryption |
| `seerdb.common.tns` | row value encode / decode, including the framing chosen for each LOB-class cell |
| `seerdb.server` | the Mirror: sessions, and which backend call each statement dispatches to |

```python
logging.getLogger('seerdb.common.tns').setLevel(logging.DEBUG)
```

The row-codec lines report exactly the fields the encoder and decoder
branch on, so a value that desyncs a row usually shows up as an encoder
and a decoder disagreeing on one of them. The calls are guarded, so a
disabled level costs nothing per row.

## Contributing

Pull requests are welcome. Please read
[`CONTRIBUTING.md`](CONTRIBUTING.md) first — seerdb's clean-room
posture means there are a few sources you must NOT consult when
preparing a contribution, and a few citation expectations to follow
when you open a PR.

## Trademarks

Oracle and Oracle Database are trademarks or registered trademarks of Oracle
Corporation and/or its affiliates. seerdb is an independent, unaffiliated,
clean-room project — not endorsed by, sponsored by, or affiliated with Oracle
Corporation. References to "Oracle" are nominative, describing the database this
driver interoperates with. See [`NOTICE`](NOTICE).

## License

Licensed under the [MIT License](LICENSES/MIT.txt).
This project is [REUSE](https://reuse.software/) compliant.

For the third-party components seerdb depends on and their licenses — a
CycloneDX SBOM attached to each release, plus the Mirror's database-side
components — see [`docs/SBOM.md`](docs/SBOM.md).
