# SPDX-FileCopyrightText: 2019 Peter Lemenkov <lemenkov@gmail.com>
# SPDX-License-Identifier: MIT

"""Non-I/O cursor logic shared by the sync and async cursors (#553).

`Cursor` (sync) and `AsyncCursor` (async) duplicate a body of methods whose
logic contains no ``await`` and touches no socket — the DB-API accessor
properties, bind-variable / batch-error helpers, and the buffered (client-side)
scroll bookkeeping. `_CursorLogic` holds that shared logic; both concrete cursor
classes inherit it, so a single definition serves both and the sync/async parity
holds by construction. The genuinely I/O-bound methods (execute, fetch*, the
server-side scroll path, close, iteration) stay per-class, but what they decide
between their I/O calls -- an execute's binds, request and reply, a scroll's
target -- is here, and each class keeps only the calls (#2919).

The shared ``__init__`` establishes the cursor state the concrete I/O methods
read and write.
"""

from __future__ import annotations

from typing import TYPE_CHECKING, Any, NamedTuple

from seerdb.client.defaults import defaults
from seerdb.client.typehandlers import build_fetch_plan
from seerdb.common.datatypes import Var
from seerdb.common.exceptions import (
    DatabaseError,
    NotSupportedError,
    ProgrammingError,
    compilation_warning,
    ora_error,
)
from seerdb.common.exceptions import (
    Warning as DbWarning,
)
from seerdb.common.sqltext import (
    bind_placeholders,
    is_plsql,
    returning_bind_positions,
)
from seerdb.common.tns_consts import (
    FIELD_VERSION_12_1,
    ORA_ARRAY_DML_ERRORS,
    ORA_NO_DATA_FOUND,
    TNS_FETCH_ORIENTATION_ABSOLUTE,
    TNS_FETCH_ORIENTATION_FIRST,
    TNS_FETCH_ORIENTATION_LAST,
    TNS_FETCH_ORIENTATION_RELATIVE,
    TNS_OER_WARN_COMPILATION_ERROR,
    TNS_TYPE_BLOB,
    TNS_TYPE_CLOB,
)


class _Reply(NamedTuple):
    # What _reply_status read from an execute's reply, for the steps after it.
    Result: tuple
    OraCode: int
    ColMeta: list | None
    ServerRowCount: Any
    Rows: list | None
    LastRowid: str | None


def _lob_var_payload(V: object) -> tuple[bool, bytes | str] | None:
    # A CLOB / BLOB bound through a Var (cursor.var / setinputsizes) has no
    # inline wire form -- its value rides as a temp-LOB locator, the way
    # python-oracledb's createlob does (#902). For such a Var with a non-NULL
    # value, whether it is a BLOB and what to write into the temp LOB; None for
    # any other bind. A NULL Var (a pure OUT, or a NULL IN bind) keeps its typed
    # form, which carries the LOB bind OAC.
    if not (
        isinstance(V, Var)
        and not V.is_array
        and V.dbtype.tns_type in (TNS_TYPE_CLOB, TNS_TYPE_BLOB)
        and V._value is not None
    ):
        return None
    Payload = (
        bytes(V._value) if isinstance(V._value, (bytes, bytearray)) else str(V._value)
    )
    return (V.dbtype.tns_type == TNS_TYPE_BLOB, Payload)


def _declared_bind(declared: object, value: object) -> Var:
    # One bind whose type was declared rather than deduced. An integer declares a
    # string of that size, which is what PEP 249's "size" means and what
    # python-oracledb does with one; anything else is a type as `var()` takes it.
    if isinstance(declared, int) and not isinstance(declared, bool):
        variable = Var(str, declared)
    else:
        variable = Var(declared)
    if value is not None:
        variable.setvalue(0, value)
    return variable


def _bound_like(template: Var, value: object) -> Var:
    # A further row's bind through the variable an input type handler returned
    # for the first: the same type, size and inconverter (#2458).
    variable = Var(
        template._pytype or template.dbtype,
        template.size,
        inconverter=template.inconverter,
    )
    variable.setvalue(0, value)
    return variable


def _touched_rowid(rowid: str | None, rowcount: object) -> str | None:
    """The ``lastrowid`` a DML / DDL reply reports (#1078).

    A statement that affected no rows touched no row, so it has no rowid,
    whatever the status token carries. The token can echo an earlier row: after
    a SELECT on the same cursor, 23ai's reply to a DELETE that matched nothing
    carried the rowid of the row the SELECT had fetched. python-oracledb reports
    None there, and its suite asserts it (test_4321).
    """
    if isinstance(rowcount, int) and rowcount == 0:
        return None
    return rowid


class _CursorLogic:
    """Shared non-I/O logic for `Cursor` / `AsyncCursor` (#553)."""

    # The default number of rows fetchmany() returns and a scrollable cursor
    # refills per batch — 100, matching oracledb (oracledb.defaults.arraysize). A
    # bare fetchmany() then returns up to 100 rows as it does under oracledb, not 1.
    # (The wire prefetch for a normal cursor is the connection's `fetch`, separate
    # from this.)
    arraysize: int = 100
    # Rows the server prefetches on a scrollable open (oracledb's prefetchrows
    # default). Kept small so the open does not drain the cursor to EOF, which
    # would break the subsequent scroll re-execute (#181).
    prefetchrows: int = 2

    def __init__(self, connection, scrollable: bool = False):
        self._connection = connection
        self._description: list[tuple] | None = None
        self._annotations: list[dict | None] | None = None
        self._rows: list[list] = []
        self._row_index: int = 0
        self._rowcount: int = -1
        self._closed: bool = False
        self._lastrowid: str | None = None
        # The bind directions the last PL/SQL execute's IOV reported, one per
        # bind (16 OUT, 32 IN, 48 IN OUT), or None when the last statement was
        # not a block. The wire carries no direction on the way IN, so this is
        # the only place a caller can learn what the server decided -- which the
        # Mirror's passthrough forwards so its own client is told the truth
        # rather than "everything is OUT" (#1064).
        self._bind_directions: list[int] | None = None
        self._rowfactory = None
        # The warning the last execute reported, or None (#993). A condition the
        # server raises alongside a call that SUCCEEDED -- a PL/SQL object
        # created with compilation errors -- so it is an attribute, never
        # raised. Present from construction: a caller may read it before any
        # execute has run.
        self.warning: DbWarning | None = None
        # Scrollable cursor. With scrollable=True a SELECT is fetched lazily from
        # a kept-open server cursor: scroll() repositions server-side and
        # fetchone/many pull batches on demand (#181). With scrollable=False the
        # whole result set is buffered on execute and scroll() is a local
        # reposition (#161) — kept for backwards compatibility.
        self._scrollable = bool(scrollable)
        # Server-side scroll state (only used when scrollable and a SELECT is
        # open). _scroll_active gates the lazy path; the buffer window spans
        # absolute rows [_scroll_buf_min, _scroll_buf_max), and _scroll_consumed
        # is the absolute row number of the last row returned (oracledb's
        # rowcount), used to compute relative-scroll targets.
        self._scroll_active: bool = False
        self._scroll_cursor_id: int = 0
        self._scroll_rowformat: list | None = None
        self._scroll_buf_min: int = 0
        self._scroll_buf_max: int = 0
        self._scroll_consumed: int = 0
        self._scroll_eof: bool = False
        # Pending implicit result sets (#121): (row_format, cursor_id) queue
        # left by a DBMS_SQL.RETURN_RESULT block, consumed via nextset().
        self._implicit_results: list = []
        # Bind types declared by setinputsizes for the next execute (#696), as
        # (positional, by name). Cleared once that execute has used them.
        self._inputsizes: tuple[tuple, dict] = ((), {})
        # seerdb.defaults, read as the cursor is opened (#2458).
        self.arraysize = defaults.arraysize
        self.prefetchrows = defaults.prefetchrows
        # The type handlers (#2458); None defers to the connection's.
        self.outputtypehandler = None
        self.inputtypehandler = None
        # Set while a block's executemany runs its rows one by one (#2479), whose
        # binds the handler has already seen as one batch.
        self._binds_handled = False
        # The per-column plan the handler and fetch_decimals made for the
        # current result set, applied as each row is fetched; None when no
        # column needs one. fetch_decimals as the last execute had it.
        self._fetch_plan: list | None = None
        self._fetch_decimals: bool = defaults.fetch_decimals

    def _handled_binds(
        self, Bind: list, Batch: list | None
    ) -> tuple[list, list | None]:
        """Bind and Batch with the input type handler applied (#2458).

        The handler, the cursor's else the connection's, is called once per bind
        position that isn't already a Var -- one the caller made, or one
        setinputsizes declared -- with the first row's value and the number of
        rows, as python-oracledb calls it. A Var it returns binds that position
        in every row: each row's value goes through its inconverter and must
        then fit its type."""
        if self._binds_handled:
            # A block's executemany already ran the handler over its batch.
            return Bind, Batch
        Handler = self.inputtypehandler
        if Handler is None:
            Handler = getattr(self._connection, 'inputtypehandler', None)
        if Handler is None or not Bind:
            return Bind, Batch
        Rows = [Bind] + list(Batch or [])
        Out = [list(Row) for Row in Rows]
        for Index, Value in enumerate(Bind):
            if isinstance(Value, Var):
                continue
            Template = Handler(self, Value, len(Rows))
            if Template is None:
                continue
            if not isinstance(Template, Var):
                raise ProgrammingError(
                    'an input type handler must return None or a variable from '
                    f'cursor.var(), not {type(Template).__name__}'
                )
            Template.setvalue(0, Value)
            Out[0][Index] = Template
            for Row in Out[1:]:
                if Index < len(Row) and not isinstance(Row[Index], Var):
                    Row[Index] = _bound_like(Template, Row[Index])
        return Out[0], (Out[1:] if Batch else Batch)

    def _plan_fetch(self) -> None:
        # Called wherever a new result set is described (#2458). A handler that
        # raises, or a conversion that is refused, leaves no result set behind:
        # the statement failed as far as the caller is concerned.
        if self._description is None:
            self._fetch_plan = None
            return
        try:
            self._fetch_plan = build_fetch_plan(
                self, self._description, self._fetch_decimals
            )
        except BaseException:
            self._fetch_plan = None
            self._description = None
            self._annotations = None
            self._rows = []
            raise

    def _fetch_decimals_for(self, fetch_decimals: bool | None) -> None:
        # An execute's fetch_decimals, else seerdb.defaults'.
        self._fetch_decimals = (
            defaults.fetch_decimals if fetch_decimals is None else bool(fetch_decimals)
        )

    @property
    def scrollable(self) -> bool:
        """Whether this cursor was opened scrollable (#161). seerdb's
        result-set buffer makes scroll() available on any cursor, so this is
        primarily for oracledb API compatibility."""
        return self._scrollable

    @scrollable.setter
    def scrollable(self, value: bool) -> None:
        self._scrollable = bool(value)

    @property
    def description(self) -> list[tuple] | None:
        return self._description

    @property
    def bind_directions(self) -> list[int] | None:
        """The bind directions the last PL/SQL block's reply reported (#1064).

        One per bind -- 16 OUT, 32 IN, 48 IN OUT -- or None when the last
        statement was not a block, or carried no binds. A server reports these
        only on the way back, so nothing else in the API can tell an IN bind
        from an OUT one."""
        return self._bind_directions

    @property
    def annotations(self) -> list[dict | None] | None:
        """Per-column SQL annotations (23ai) for the last SELECT, aligned with
        `description`: a list with one entry per column — a `{name: value}` dict
        for an annotated column (value is '' for a name-only annotation) or
        `None` for a column with no annotations. `None` overall when the last
        statement produced no result set or the server is pre-23ai."""
        return self._annotations

    @property
    def rowcount(self) -> int:
        # For a lazy server-side scrollable cursor, rowcount tracks the number of
        # rows consumed so far (the absolute position of the last row returned),
        # matching oracledb; otherwise it is the buffered result-set size / DML
        # affected-row count.
        if self._scroll_active:
            return self._scroll_consumed
        return self._rowcount

    @property
    def connection(self):
        return self._connection

    @property
    def rowfactory(self):
        """Optional callable applied to each fetched row. It is called with the
        row's column values as positional arguments (oracledb semantics), e.g.
        `cur.rowfactory = lambda *a: dict(zip([c[0] for c in cur.description], a))`.
        None (the default) yields plain tuples."""
        return self._rowfactory

    @rowfactory.setter
    def rowfactory(self, value) -> None:
        self._rowfactory = value

    @property
    def lastrowid(self):
        """ROWID (string) of the last row an INSERT / UPDATE / DELETE touched,
        or None when the last statement produced no rowid (SELECT, DDL, or a
        multi-row/zero-row change). PEP 249 optional attribute."""
        return self._lastrowid

    def var(
        self,
        typ,
        size=None,
        arraysize: int = 1,
        inconverter=None,
        outconverter=None,
        typename: str | None = None,
        encoding_errors: str | None = None,
        bypass_decode: bool = False,
        convert_nulls: bool = False,
    ) -> Var:
        """Create a bind variable that can receive an OUT / IN OUT value.

        `typ` is a Python type (`int`, `str`, `bytes`, `datetime`, ...) or an
        `seerdb` type constant (`seerdb.NUMBER`, `seerdb.STRING`,
        `seerdb.DB_TYPE_*`). Pass the returned `Var` in a `callproc` /
        `execute` parameter list and read the result with `getvalue()`, or
        return it from an `outputtypehandler` to say what a fetched column
        becomes (#2458).

        The rest are python-oracledb's: `arraysize` (reported as
        `num_elements`), `inconverter` (applied to a value set on it),
        `outconverter` (applied to each value fetched into it, and to NULL too
        with `convert_nulls`). `typename`, `encoding_errors` and
        `bypass_decode` are refused, not ignored, since seerdb doesn't act on
        them.
        """
        if typename is not None:
            raise NotSupportedError(
                'var(typename=...) is not supported; pass the type from '
                'connection.gettype() as typ'
            )
        if encoding_errors is not None or bypass_decode:
            raise NotSupportedError(
                'var(encoding_errors=..., bypass_decode=...) is not supported'
            )
        V = Var(
            typ,
            size,
            num_elements=max(int(arraysize), 1),
            inconverter=inconverter,
            outconverter=outconverter,
            convert_nulls=convert_nulls,
        )
        return V

    def getbatcherrors(self) -> list:
        """Errors collected by the most recent ``executemany(batcherrors=True)``.

        Returns a list of ``DatabaseError`` objects, one per failed row, each
        carrying ``.offset`` (the 0-based row index in the batch), ``.code``
        (the ORA number) and the message. Empty if the last statement had no
        batch errors. oracledb-compatible.
        """
        Out = []
        for E in getattr(self, '_batcherrors', []):
            Code = E.get('code')
            Exc = ora_error(Code, E.get('message'))
            Exc.offset = E.get('offset')
            Out.append(Exc)
        return Out

    def getarraydmlrowcounts(self) -> list:
        """Per-iteration row counts from the most recent
        ``executemany(arraydmlrowcounts=True)``.

        Returns a list of ints, one per row in the batch, giving how many rows
        that iteration affected (e.g. an UPDATE matching 3 rows yields 3).
        Empty if the last statement didn't request row counts. Requires a 12.1+
        server. oracledb-compatible.
        """
        return list(getattr(self, '_arraydmlrowcounts', []))

    # --- execute: what both cursors decide around their I/O (#2919) ---

    if TYPE_CHECKING:
        # Each cursor's own, called from the shared steps below.
        def _check_open(self) -> None: ...

        def _release_scroll_cursor(self) -> None: ...

        def _resolve_cursor_binds(self, Bind: list) -> list: ...

    def _execute_binds(
        self, operation: str, parameters, fetch_decimals: bool | None
    ) -> list:
        # The binds an execute starts from: the parameters resolved against the
        # statement, a LOB object bound by its locator, and an open cursor as
        # the REF CURSOR it names (#1047). Re-executing frees any cursor a prior
        # scrollable SELECT left open (#181).
        from seerdb.client.cursor import _bind_temp_lobs, _resolve_parameters

        self._check_open()
        self._fetch_decimals_for(fetch_decimals)
        self._release_scroll_cursor()
        Bind = _bind_temp_lobs(
            _resolve_parameters(operation, parameters), self._connection
        )
        Bind = self._resolve_cursor_binds(Bind)
        # An ALTER SESSION may set the session's zone (#2762).
        self._connection._ltz_note_statement(operation)
        return Bind

    def _typed_batch(
        self, operation: str, Bind: list, Batch: list | None
    ) -> tuple[list, list | None]:
        # A pending setinputsizes types the binds it names before anything else
        # looks at them, and is spent by this execute (#696).
        Bind = self._typed_binds(operation, Bind)
        if Batch:
            Batch = [self._typed_binds(operation, Row) for Row in Batch]
        # Then the input type handler, for each bind still untyped (#2458).
        return self._handled_binds(Bind, Batch)

    def _execute_request(
        self,
        operation: str,
        Bind: list,
        Batch: list | None,
        BatchErrors: bool,
        ArrayDmlRowCounts: bool,
    ) -> dict[str, Any]:
        # The connection's execute keywords, once the binds are final.
        from seerdb.client.cursor import (
            _check_object_bind_support,
            _check_returning_support,
        )

        self._inputsizes = ((), {})
        _check_object_bind_support(self._connection, Bind, Batch)
        Kw: dict[str, Any] = {
            'Bind': Bind,
            'Batch': Batch,
            'BatchErrors': BatchErrors,
            'ArrayDmlRowCounts': ArrayDmlRowCounts,
        }
        ReturnBinds = returning_bind_positions(operation, len(Bind or []))
        _check_returning_support(self._connection, ReturnBinds, operation)
        if ReturnBinds:  # DML RETURNING ... INTO (#120)
            Kw['ReturnBinds'] = ReturnBinds
        # Server-side scrollable open (#181): mark the cursor scrollable and cap
        # the open's prefetch to prefetchrows so it stays mid-stream. Gated to a
        # session at 10.2 or later, a thin OALL8 one to 9.2 included (#2809);
        # 9i's ALL7 and native OALL8 forms fall back to the buffered scroll (#161).
        if self._scrollable and self._connection._scrolls_server_side():
            Kw['scrollable'] = True
            # 0 is a real answer, not a missing one: it opens the cursor and
            # reads NOTHING, which is what binding it into a PL/SQL block needs
            # (the block fetches from row one) and what python-oracledb's
            # prefetchrows=0 means. Clamping it to 1 silently consumed a row,
            # so the block resumed one row late (#1048).
            Kw['Prefetch'] = max(int(self.prefetchrows), 0)
        return Kw

    def _reply_status(self, Result, BatchErrors: bool) -> _Reply:
        # Read an execute's decoded reply up to its binds: the warning, the
        # batch errors and row counts, and the error it raises, if any. Split
        # out of _run (#158) so the request pipelining path can reuse it on a
        # response it read out-of-band, without re-sending the request.
        # Wire result tuple from decode_token_oer:
        #   (call_status, oracle_error_code, cursor_id, (rowcount, col_meta),
        #    rows, message_or_none, last_rowid, batch_errors, row_counts,
        #    error_offset)
        # The trailing slots were added incrementally; tolerate a shorter shape
        # so a stale build doesn't crash here.
        from seerdb.client.cursor import _iov_directions

        try:
            OraCode = Result[1]
            RetFormat = Result[3]
            Rows = Result[4]
            Message = Result[5] if len(Result) > 5 else None
            LastRowid = Result[6] if len(Result) > 6 else None
            ErrorOffset = Result[9] if len(Result) > 9 else None
            WarnFlags = Result[10] if len(Result) > 10 else 0
        except (TypeError, IndexError, ValueError) as exc:
            raise DatabaseError(f'unexpected wire response: {Result!r}') from exc

        # `cursor.warning` (#993): a CREATE that produced a PL/SQL object with
        # compilation errors SUCCEEDS -- the object exists, invalid -- and says
        # so only with bit 0x20 of the OER's warn byte. Set here and cleared by
        # the next execute that does not raise it, so a DROP of the same object
        # clears it.
        self.warning = (
            compilation_warning()
            if WarnFlags & TNS_OER_WARN_COMPILATION_ERROR
            else None
        )

        # Array-DML batch errors (#18): each entry is {offset, code, message}.
        self._batcherrors = list(Result[7]) if len(Result) > 7 else []
        # Array-DML per-iteration row counts (#18): list of ints, one per row.
        self._arraydmlrowcounts = (
            list(Result[8]) if len(Result) > 8 and Result[8] else []
        )

        # The column metadata of a result set, if this reply carries one. Read
        # before the error gate below, which needs it to tell an end-of-fetch
        # ORA-01403 from a real one.
        ServerRowCount = None
        ColMeta = None
        if isinstance(RetFormat, tuple) and len(RetFormat) >= 2:
            ServerRowCount = RetFormat[0]
            if isinstance(RetFormat[1], list):
                ColMeta = RetFormat[1]

        # ORA-24381 ("error(s) in array DML") is the summary code the server
        # returns when batcherrors collected per-row failures — not a fatal
        # error. Surface them through getbatcherrors() instead of raising.
        #
        # ORA-01403 is the end-of-fetch sentinel ONLY for a statement that
        # fetches. A `SELECT ... INTO` inside a PL/SQL block that matches no row
        # raises it as a real error, and masking it there turned every such
        # block into a silent success handing back NULL -- the caller's OUT
        # variable simply stayed None (#1039). A query's execute reply carries
        # the column metadata, so its presence is what tells the two apart:
        # nothing can be at the end of a fetch that never had rows to fetch.
        NonFatal: tuple[int, ...] = (0,)
        if ColMeta:
            NonFatal += (ORA_NO_DATA_FOUND,)
        if BatchErrors:
            NonFatal += (ORA_ARRAY_DML_ERRORS,)
        if OraCode not in NonFatal:
            # An executemany whose batch aborts part-way really DID apply the
            # rows before the failing one, and the server reports how many in
            # the same OER field a success reports its own count. Setting it
            # before the raise is what lets a caller read cursor.rowcount in the
            # except block and know what to retry -- it used to read the -1 the
            # cursor was constructed with, or a count left over from an earlier
            # statement, neither of which says anything (#998).
            if isinstance(RetFormat, tuple) and isinstance(RetFormat[0], int):
                self._rowcount = RetFormat[0]
            Exc = ora_error(OraCode, Message)
            # oracledb parity: the 0-based character offset of the error in the
            # statement text, for a parse/bind error (0 when the server reports none).
            Exc.offset = ErrorOffset
            raise Exc

        self._bind_directions = _iov_directions(Result)
        return _Reply(Result, OraCode, ColMeta, ServerRowCount, Rows, LastRowid)

    def _reply_described(self, Reply: _Reply) -> bool:
        # After the binds: queue the implicit result sets and describe the
        # reply. True for a result set, whose rows the cursor resolves and hands
        # to _reply_rows.
        from seerdb.client.cursor import (
            _col_annotations,
            _column_description,
            _extract_implicit_results,
        )

        # Implicit result sets (#121): queue any DBMS_SQL.RETURN_RESULT cursors
        # for nextset() to fetch on demand.
        self._implicit_results = _extract_implicit_results(Reply.Result)
        if not Reply.ColMeta:
            # DDL / DML / non-result-set statement. OER carries the affected
            # row count in its success-iters field; surface it, along with the
            # touched-row rowid (None for DDL / zero-row changes).
            Count = Reply.ServerRowCount
            self._lastrowid = _touched_rowid(Reply.LastRowid, Count)
            self._description = None
            self._annotations = None
            self._fetch_plan = None
            self._rows = []
            self._rowcount = Count if isinstance(Count, int) else -1
            self._row_index = 0
            return False
        # A result set (SELECT): no "last modified row", so lastrowid is
        # cleared even though the server echoes the last fetched row's rowid in
        # the OER.
        self._lastrowid = None
        self._description = [_column_description(C) for C in Reply.ColMeta]
        self._annotations = [_col_annotations(C) for C in Reply.ColMeta]
        self._plan_fetch()
        return True

    def _reply_rows(self, Reply: _Reply, Rows: list) -> None:
        # A result set's first rows, resolved, as the buffer.
        self._rows = Rows
        # For SELECT, the OER's success-iters value is the per-call fetch count,
        # not the total result set size; len(rows) is the answer callers expect
        # from cursor.rowcount.
        self._rowcount = len(Rows)
        if self._scrollable and self._connection._scrolls_server_side():
            # Server-side scrollable open (#181): the cursor stays open and this
            # reply holds only the first prefetched batch. Record the window so
            # scroll()/fetchone can reposition + pull more lazily. Gated as the
            # request is; where the open drained, scroll stays buffered (#161).
            Result = Reply.Result
            CursorId = (
                Result[2] if len(Result) > 2 and isinstance(Result[2], int) else 0
            )
            self._init_scroll_window(
                CursorId,
                Reply.ColMeta or [],
                Reply.ServerRowCount,
                len(Rows),
                Reply.OraCode == ORA_NO_DATA_FOUND,
            )
        self._row_index = 0

    def _executemany_rows(self, operation: str, seq_of_parameters) -> list:
        # Each row's binds for an executemany. With no rows, the cursor is left
        # as an execute of nothing leaves it, and the list is empty.
        from seerdb.client.cursor import _bind_temp_lobs, _resolve_parameters

        self._batcherrors = []
        self._arraydmlrowcounts = []
        Rows = [
            _bind_temp_lobs(_resolve_parameters(operation, P), self._connection)
            for P in seq_of_parameters
        ]
        if not Rows:
            self._description = None
            self._rows = []
            self._rowcount = 0
            self._row_index = 0
        return Rows

    def _executemany_check(self, arraydmlrowcounts: bool) -> None:
        self._check_open()
        if arraydmlrowcounts and self._connection.field_version < FIELD_VERSION_12_1:
            raise NotSupportedError('arraydmlrowcounts requires an Oracle 12.1+ server')

    def _init_scroll_window(
        self, cursor_id: int, colmeta: list, server_rowcount, batch_len: int, eof: bool
    ) -> None:
        # Arm the lazy server-side scroll path after a scrollable open.
        self._scroll_active = True
        self._scroll_cursor_id = cursor_id
        self._scroll_rowformat = colmeta
        self._scroll_set_window(server_rowcount, batch_len)
        self._scroll_eof = eof
        self._scroll_last_row = self._rows[-1] if self._rows else None

    def _scroll_prev_row(self):
        # The row a scroll re-execute's first row may repeat by its bit vector:
        # the last the server sent on this cursor, kept when a scroll ran off the
        # end and emptied the buffer. 9.2 sent row 1 after such a scroll as "the
        # same as the previous row", meaning the open's, and with no row to copy
        # it read back as None (#2809).
        return self._rows[-1] if self._rows else self._scroll_last_row

    def _scroll_note(self, batch: list) -> None:
        if batch:
            self._scroll_last_row = batch[-1]

    def _scroll_set_window(self, server_rowcount, batch_len: int) -> None:
        # Place the buffer window from the server's cumulative rowcount (the
        # absolute 1-based row number of the last row in the batch) and the batch
        # size, mirroring oracledb's _post_process_scroll. _scroll_consumed is
        # the absolute position of the last row already returned to the caller.
        if batch_len <= 0:
            self._scroll_buf_min = self._scroll_buf_max = 0
            self._scroll_consumed = 0
            self._row_index = 0
            return
        Srv = server_rowcount if isinstance(server_rowcount, int) else batch_len
        self._scroll_buf_min = Srv - batch_len + 1
        self._scroll_buf_max = self._scroll_buf_min + batch_len
        self._scroll_consumed = self._scroll_buf_min - 1
        self._row_index = 0

    def _scroll_target(self, value: int, mode: str) -> tuple[int, int] | None:
        # #181 server-side scroll: map the mode to a fetch orientation + desired
        # 1-based row, for a re-execute of the open cursor at the new position
        # (oracledb's _create_scroll_message). A target already in the current
        # buffer is satisfied here, with no round trip, and gives None.
        if mode == 'relative':
            Orientation = TNS_FETCH_ORIENTATION_RELATIVE
            Desired = self._scroll_consumed + value
        elif mode == 'absolute':
            Orientation = TNS_FETCH_ORIENTATION_ABSOLUTE
            Desired = value
        elif mode == 'first':
            Orientation = TNS_FETCH_ORIENTATION_FIRST
            Desired = 1
        elif mode == 'last':
            Orientation = TNS_FETCH_ORIENTATION_LAST
            Desired = 0
        else:
            raise ProgrammingError(f'invalid scroll mode: {mode!r}')
        # A target before the first row leaves the result set (PEP 249); raise
        # locally rather than sending an invalid position to the server.
        if mode in ('relative', 'absolute') and Desired < 1:
            raise IndexError('scroll operation would leave the result set')
        # Buffer hit: the target row is already in the current window -- just
        # move the index.
        if mode != 'last' and self._scroll_buf_min <= Desired < self._scroll_buf_max:
            self._row_index = Desired - self._scroll_buf_min
            self._scroll_consumed = Desired - 1
            return None
        return (Orientation, Desired)

    def _scroll_landed(self, batch: list, eof: bool, server_rowcount) -> None:
        # Take a scroll re-execute's batch as the buffer (oracledb's
        # _post_process_scroll). An empty batch scrolled off the end: the window
        # resets to empty, so a later scroll() can't buffer-hit a stale one, and
        # the next fetchone returns None.
        self._scroll_note(batch)
        self._rows = batch
        self._scroll_set_window(server_rowcount, len(batch))
        self._scroll_eof = eof or not batch

    def _scroll_buffered(self, value: int, mode: str) -> None:
        # #161 fallback: the whole result set is in self._rows, so scroll() is a
        # local index move. Used for non-scrollable cursors.
        Count = len(self._rows)
        if mode == 'relative':
            Target = self._row_index + value
        elif mode == 'absolute':
            Target = value
        elif mode == 'first':
            Target = 1
        elif mode == 'last':
            Target = Count
        else:
            raise ProgrammingError(f'invalid scroll mode: {mode!r}')
        if Target < 1 or Target > Count:
            raise IndexError('scroll operation would leave the result set')
        self._row_index = Target - 1

    def setinputsizes(self, *args, **kwargs) -> None:
        """Declare the type of one or more binds for the next execute.

        A bind's type is normally read off the value, which works until the
        value cannot say what it is: a `None` carries no type, the server infers
        CHAR, and comparing that to a DATE or a NUMBER column is refused with
        ORA-00932. Declaring the type here is the way to say what the value
        cannot (#696).

        Positional arguments name the placeholders in order, one each, with
        `None` to leave one alone; keyword arguments name them by bind name.
        Each is a type as `var()` takes it — a Python type or an `seerdb.*`
        constant — or an integer, which sizes a string bind. Matches
        python-oracledb.

        The declaration applies to the next `execute` or `executemany` and is
        forgotten afterwards, as PEP 249 specifies. Calling it with no arguments
        discards a pending one.
        """
        self._inputsizes = (tuple(args), dict(kwargs))

    def _typed_binds(self, SQL: str, Bind: list) -> list:
        # Apply a pending setinputsizes to a resolved bind list, by wrapping each
        # declared position in a Var of that type. A Var's OAC announces its
        # declared type rather than guessing from the value, which is the whole
        # point; its row data is the value itself, so an ordinary IN bind still
        # sends exactly what it did before (#696).
        (positional, named) = self._inputsizes
        if not positional and not named:
            return Bind
        wanted: dict[int, object] = {}
        for index, declared in enumerate(positional):
            if declared is not None and index < len(Bind):
                wanted[index] = declared
        if named:
            # Placeholder names in the order the values were resolved into, so a
            # name maps to the same position the value took.
            names = [
                name for name, _quoted in bind_placeholders(SQL, dedupe=is_plsql(SQL))
            ]
            for index, name in enumerate(names):
                declared = named.get(name) or named.get(name.lower())
                if declared is not None and index < len(Bind):
                    wanted[index] = declared
        if not wanted:
            return Bind
        Out = list(Bind)
        for index, declared in wanted.items():
            value = Out[index]
            if isinstance(value, Var):
                continue  # already carries its own declared type
            Out[index] = _declared_bind(declared, value)
        return Out

    def setoutputsize(self, size, column=None) -> None:
        pass
