# SPDX-FileCopyrightText: 2019 Peter Lemenkov <lemenkov@gmail.com>
# SPDX-License-Identifier: MIT

"""Async PEP 249-style cursor. Mirrors `seerdb.client.cursor.Cursor` but with
`async def` for every method that touches the wire."""

from seerdb.client._conn_logic import (
    plsql_inline_limit,
    refuse_pre10_cursor_in_bind,
    temp_lobs_available,
)
from seerdb.client._cursor_logic import _CursorLogic, _lob_var_payload
from seerdb.client.cursor import (
    _assign_out_binds,
    _assign_return_binds,
    _col_annotations,
    _column_description,
    _image_charset,
    _object_bind_lob_values,
    _object_with_lobs,
    _out_bind_lobs_to_read,
    _return_bind_lobs_to_read,
    _with_object_bind_lobs,
    cursor,
)
from seerdb.client.typehandlers import apply_fetch_plan, lob_columns
from seerdb.common.datatypes import TempLob, Var
from seerdb.common.exceptions import (
    DatabaseError,
    InterfaceError,
    NotSupportedError,
)
from seerdb.common.sqltext import is_plsql
from seerdb.common.tns_consts import (
    AL32UTF8_CHARSET,
)


class AsyncCursor(_CursorLogic):
    """Async equivalent of `seerdb.client.cursor.Cursor`.

    Result-set handling is the same: the rows the server sends back in
    the EXEC / FETCH response are buffered locally, and fetchone /
    fetchmany / fetchall walk the buffer. `async for` iteration and
    `async with` context manager are both supported.
    """

    def _check_open(self) -> None:
        if self._closed:
            raise InterfaceError('cursor is closed')
        if self._connection is None or self._connection._writer is None:
            raise InterfaceError('connection is closed')

    async def close(self) -> None:
        self._release_scroll_cursor()
        self._closed = True
        self._description = None
        self._annotations = None
        self._rows = []
        self._row_index = 0

    def _release_scroll_cursor(self) -> None:
        # Queue the kept-open scrollable cursor for close (#181); reuses the #191
        # close-piggyback queue so it rides the next call (no extra round trip).
        if self._scroll_active and self._scroll_cursor_id:
            Conn = self._connection
            if Conn is not None and getattr(Conn, '_writer', None) is not None:
                try:
                    Conn._close_cursor_later(self._scroll_cursor_id)
                except Exception:
                    # Best-effort cleanup (see sync Cursor._release_scroll_cursor):
                    # the server frees the cursor on session end regardless.
                    pass
        self._scroll_active = False
        self._scroll_last_row: list | None = None
        self._scroll_cursor_id = 0

    async def execute(
        self, operation: str, parameters=None, *, fetch_decimals: bool | None = None
    ) -> 'AsyncCursor':
        Bind = self._execute_binds(operation, parameters, fetch_decimals)
        Bind = await self._promote_large_lob_binds(operation, Bind)
        # A plain loop: an await inside a nested comprehension is a SyntaxError
        # before Python 3.12.
        Made: list[list] = []
        for Pending in _object_bind_lob_values(Bind):
            Lobs = []
            for Type, Content in Pending:
                Lobs.append(await self._connection.createlob(Type, Content))
            Made.append(Lobs)
        Bind = _with_object_bind_lobs(Bind, Made)
        return await self._run(operation, Bind)

    async def parse(self, operation: str) -> None:
        """Async port of `Cursor.parse` (#1018): parse without running."""
        self._check_open()
        self._release_scroll_cursor()
        Result = await self._connection.execute(operation, ParseOnly=True)
        await self._apply_result([], Result)

    def _resolve_cursor_binds(self, Bind: list) -> list:
        """Async port of `Cursor._resolve_cursor_binds` (#1047): an open
        AsyncCursor bind becomes the REF CURSOR sentinel carrying its id."""
        if not Bind:
            return Bind
        Out: list = []
        for Value in Bind:
            if not isinstance(Value, AsyncCursor):
                Out.append(Value)
                continue
            refuse_pre10_cursor_in_bind(self._connection)
            CursorId = Value._scroll_cursor_id if Value._scroll_active else 0
            if not CursorId:
                raise NotSupportedError(
                    'binding a cursor as a REF CURSOR parameter needs one that '
                    'is still open on the server with its rows unread; open it '
                    'with connection.cursor(scrollable=True) so the driver '
                    'leaves it open rather than draining it'
                )
            Sentinel = cursor()
            Sentinel.id = CursorId
            Out.append(Sentinel)
        return Out

    async def _promote_large_lob_binds(self, operation: str, Bind: list) -> list:
        """Async port of `Cursor._promote_large_lob_binds` (#91): stream a
        > 32767-byte CLOB / BLOB bind for a PL/SQL block into a server temp LOB
        and bind the locator, sidestepping ORA-01460. 12c+ / PL/SQL only."""
        Conn = self._connection
        if not temp_lobs_available(Conn) or not is_plsql(operation) or not Bind:
            return Bind
        Limit = plsql_inline_limit(Conn)
        Promoted = []
        for Value in Bind:
            if isinstance(Value, str) and len(Value.encode('utf-8')) > Limit:
                Locator = await Conn.create_temp_lob()
                await Conn.write_temp_lob(Locator, Value)
                Promoted.append(TempLob(Locator, False))
            elif isinstance(Value, (bytes, bytearray)) and len(Value) > Limit:
                Locator = await Conn.create_temp_lob(is_blob=True)
                await Conn.write_temp_lob(Locator, bytes(Value), is_blob=True)
                Promoted.append(TempLob(Locator, True))
            else:
                Promoted.append(Value)
        return Promoted

    async def _promote_lob_var_binds(self, Bind: list) -> list:
        # Async equivalent of Cursor._promote_lob_var_binds (#902): promote
        # each CLOB / BLOB Var's non-NULL value to a server temp LOB
        # (_lob_var_payload). 12c+ only.
        Conn = self._connection
        if not temp_lobs_available(Conn) or not Bind:
            return Bind
        Out: list = []
        for V in Bind:
            Promoted = _lob_var_payload(V)
            if Promoted is None:
                Out.append(V)
                continue
            (IsBlob, Payload) = Promoted
            Locator = await Conn.create_temp_lob(is_blob=IsBlob)
            if Payload:
                await Conn.write_temp_lob(Locator, Payload, is_blob=IsBlob)
            # The Var rides on the marker so an IN OUT LOB bind still has a
            # type to decode against and a place to land (#978).
            Out.append(TempLob(Locator, IsBlob, V))
        return Out

    async def _run(
        self,
        operation: str,
        Bind: list,
        Batch: list | None = None,
        BatchErrors: bool = False,
        ArrayDmlRowCounts: bool = False,
    ) -> 'AsyncCursor':
        (Bind, Batch) = self._typed_batch(operation, Bind, Batch)
        # A declared CLOB / BLOB value goes as a temporary LOB, every row of an
        # executemany too, as python-oracledb makes one for each (#902).
        Bind = await self._promote_lob_var_binds(Bind)
        if Batch:
            Promoted = []
            for Row in Batch:
                Promoted.append(await self._promote_lob_var_binds(Row))
            Batch = Promoted
        Kw = self._execute_request(
            operation, Bind, Batch, BatchErrors, ArrayDmlRowCounts
        )
        Result = await self._connection.execute(operation, **Kw)
        return await self._apply_result(Bind, Result, BatchErrors=BatchErrors)

    async def _apply_result(
        self, Bind: list, Result, BatchErrors: bool = False
    ) -> 'AsyncCursor':
        # Interpret a decoded execute Result into this cursor's rows / rowcount
        # / description / OUT binds; the request pipelining path reuses it on a
        # reply it read out-of-band (#158).
        Reply = self._reply_status(Result, BatchErrors)
        Conn = self._connection
        # PL/SQL OUT / IN OUT binds: write returned values back into any Var
        # objects the caller passed. REF CURSOR OUT binds are fetched here.
        for Variable, Marker in _assign_out_binds(Bind, Result, Conn):
            # 9i's REF CURSOR arrives with its rows already read (#2246).
            Rows = Marker.get('rows')
            if Rows is None:
                Rows = await Conn.fetch_all_rows(
                    Marker['cursor_id'], Marker['row_format']
                )
            Variable._value = await self._build_refcursor(Rows, Marker)
        for Variable in _out_bind_lobs_to_read(Conn, Bind):
            Variable._value = await Variable._value.aread()
        # DML RETURNING ... INTO: write the returned value list onto each Var.
        _assign_return_binds(Bind, Result, Conn)
        for Bucket, Index, Value in _return_bind_lobs_to_read(Conn, Bind):
            Bucket[Index] = await Value.aread()
        # The LTZ values OUT and RETURNING binds filled, in the session's zone
        # (#2762).
        LtzVars = [V for V in Conn._ltz_vars(Bind) if Conn._ltz_present(V._value)]
        if LtzVars:
            if Conn._ltz_needs_zones():
                await Conn._ltz_load()
            for V in LtzVars:
                V._value = Conn._ltz_value(V._value)
        if self._reply_described(Reply):
            self._reply_rows(Reply, await self._resolve_rows(Reply.Rows))
        return self

    async def _resolve_rows(self, Rows) -> list:
        # Async row resolution shared by execute and nextset: LOB cells via
        # await aread(), object/collection cells via the awaited type describe
        # (mirrors the sync _resolve_lobs + _resolve_objects).
        from seerdb.common.dbobject import (
            DbObject,
            ObjectImage,
            decode_collection_keyed,
            decode_object_image,
            decode_xmltype,
        )
        from seerdb.common.lob import (
            _DECODED_IMAGE_TYPES,
            _EXTERNAL_LOB_TYPES,
            LOB,
        )
        from seerdb.common.tns_consts import TNS_TYPE_CLOB

        ResolvedRows = []
        for Row in Rows or []:
            NewRow = list(Row)
            for I, Val in enumerate(NewRow):
                if isinstance(Val, dict) and Val.get('_refcursor'):
                    # A nested cursor -- `select ..., CURSOR(select ...)` (#826).
                    # Same marker a REF CURSOR OUT bind leaves; fetch its rows and
                    # wrap them the way _build_refcursor does.
                    # 9i's arrives with its rows already read (#2254).
                    Read = Val.get('rows')
                    if Read is None:
                        Read = await self._connection.fetch_all_rows(
                            Val['cursor_id'], Val['row_format']
                        )
                    NewRow[I] = await self._build_refcursor(
                        Read or [],
                        Val,
                    )
                elif isinstance(Val, LOB):
                    Val._connection = self._connection
                    # Keep the LOB object unless the connection asks for values
                    # (#964); a JSON / VECTOR image is never a LOB to the caller,
                    # and a BFILE is never materialised at all (#1101).
                    if Val.data_type in _EXTERNAL_LOB_TYPES:
                        continue
                    if (
                        getattr(self._connection, 'fetch_lobs', False)
                        and Val.data_type not in _DECODED_IMAGE_TYPES
                    ):
                        continue
                    NewRow[I] = await Val.aread()
                elif isinstance(Val, ObjectImage) and Val.type_name == 'XMLTYPE':
                    # XMLType (#124): decode to str, or read the CLOB locator.
                    (IsLob, XmlVal) = decode_xmltype(
                        Val.image, Val.charset or AL32UTF8_CHARSET
                    )
                    if IsLob:
                        Lob = LOB(TNS_TYPE_CLOB, XmlVal)
                        Lob._connection = self._connection
                        NewRow[I] = await Lob.aread()
                    else:
                        NewRow[I] = XmlVal
                elif isinstance(Val, ObjectImage):
                    Typ = await self._connection._describe_object_type(
                        Val.type_schema, Val.type_name
                    )
                    Charset = _image_charset(Val, self._connection)
                    if Typ is not None and Typ.is_collection:
                        (Elements, Keys) = decode_collection_keyed(
                            Val.image, Typ.element or {}, Charset
                        )
                        NewRow[I] = DbObject(
                            Val.type_name,
                            elements=Elements,
                            dbtype=Typ,
                            keys=Keys,
                        )
                    else:
                        Layout = Typ.attrs if Typ is not None else []
                        Attrs = decode_object_image(Val.image, Layout, Charset)
                        NewRow[I] = DbObject(Val.type_name, Attrs, dbtype=Typ)
                    NewRow[I] = _object_with_lobs(NewRow[I], self._connection)
            ResolvedRows.append(NewRow)
        # TIMESTAMP WITH LOCAL TIME ZONE values, in the session's zone (#2762).
        Conn = self._connection
        if any(Conn._ltz_present(R) for R in ResolvedRows):
            if Conn._ltz_needs_zones():
                await Conn._ltz_load()
            ResolvedRows = [Conn._ltz_value(R) for R in ResolvedRows]
        return ResolvedRows

    async def nextset(self) -> bool | None:
        """Advance to the next implicit result set (#121); async port of
        Cursor.nextset(). Returns True if a set became current, else None."""
        self._check_open()
        if not self._implicit_results:
            return None
        RowFormat, CursorId = self._implicit_results.pop(0)
        Rows = await self._connection.fetch_all_rows(CursorId, RowFormat)
        self._description = [_column_description(C) for C in RowFormat]
        self._annotations = [_col_annotations(C) for C in RowFormat]
        self._plan_fetch()
        self._rows = await self._resolve_rows(Rows)
        self._rowcount = len(self._rows)
        self._row_index = 0
        return True

    async def _build_refcursor(self, Rows, Marker) -> 'AsyncCursor':
        # Wrap an already-fetched REF CURSOR result set in a nested AsyncCursor.
        # Its rows resolve as the outer ones do -- LOBs, objects, and a nested
        # cursor of their own, recursively (#1464); resolving only the LOBs left
        # a CURSOR(...) cell the decoder's marker dict.
        Nested = AsyncCursor(self._connection)
        Nested._description = [_column_description(C) for C in Marker['row_format']]
        Nested._annotations = [_col_annotations(C) for C in Marker['row_format']]
        Nested._plan_fetch()  # the connection's handler applies (#2458)
        Resolved = await Nested._resolve_rows(Rows)
        Nested._rows = Resolved
        Nested._rowcount = len(Resolved)
        Nested._row_index = 0
        return Nested

    def arrayvar(self, typ, value_or_numelements, size=None) -> Var:
        """Bulk-array bind for a PL/SQL associative array (#122). See
        `seerdb.client.cursor.Cursor.arrayvar`."""
        if isinstance(value_or_numelements, int):
            num, values = value_or_numelements, []
        else:
            values = list(value_or_numelements)
            num = len(values)
        var = Var(typ, size, is_array=True, num_elements=max(num, 1))
        var._value = values
        var.has_value = bool(values)
        return var

    async def callproc(self, name: str, parameters=None) -> list:
        """Call a stored procedure. `parameters` is a positional list of plain
        values (IN) and `Var` objects (OUT / IN OUT). Returns the list with
        each `Var` replaced by its returned value."""
        self._check_open()
        Params = list(parameters) if parameters else []
        Placeholders = ', '.join(f':{I + 1}' for I in range(len(Params)))
        await self.execute(f'BEGIN {name}({Placeholders}); END;', Params)
        return [P.getvalue() if isinstance(P, Var) else P for P in Params]

    async def callfunc(self, name: str, return_type, parameters=None):
        """Call a stored function and return its value. See
        `seerdb.client.cursor.Cursor.callfunc`."""
        self._check_open()
        Ret = Var(return_type)
        Params = list(parameters) if parameters else []
        Args = ', '.join(f':{I + 2}' for I in range(len(Params)))
        await self.execute(f'BEGIN :1 := {name}({Args}); END;', [Ret] + Params)
        return Ret.getvalue()

    async def executemany(
        self,
        operation: str,
        seq_of_parameters,
        batcherrors: bool = False,
        arraydmlrowcounts: bool = False,
    ) -> 'AsyncCursor':
        # Array DML in a single round trip; see Cursor.executemany. The
        # batcherrors / arraydmlrowcounts refinements behave exactly as the sync
        # cursor's (#18): batch-error collection via getbatcherrors(), and
        # per-iteration row counts (12.1+ only) via getarraydmlrowcounts().
        self._executemany_check(arraydmlrowcounts)
        if hasattr(seq_of_parameters, '__arrow_c_stream__'):
            return await self._executemany_arrow(
                operation, seq_of_parameters, batcherrors, arraydmlrowcounts
            )
        Rows = self._executemany_rows(operation, seq_of_parameters)
        if not Rows:
            return self
        if len(Rows) > 1 and is_plsql(operation):
            return await self._executemany_block(operation, Rows)
        return await self._run(
            operation,
            Rows[0],
            Batch=Rows[1:],
            BatchErrors=batcherrors,
            ArrayDmlRowCounts=arraydmlrowcounts,
        )

    async def _executemany_arrow(
        self, operation: str, source, batcherrors: bool, arraydmlrowcounts: bool
    ) -> 'AsyncCursor':
        # Async port of Cursor._executemany_arrow (#2461).
        from seerdb.client.dataframe import arrow_batches

        Batches = arrow_batches(source, self._connection.field_version)
        if not Batches:
            return await self.executemany(operation, [])
        (Total, Errors, Counts, Offset) = (0, [], [], 0)
        for Types, Rows in Batches:
            self.setinputsizes(*Types)
            await self.executemany(
                operation,
                Rows,
                batcherrors=batcherrors,
                arraydmlrowcounts=arraydmlrowcounts,
            )
            Total += self._rowcount
            Errors += [{**E, 'offset': E['offset'] + Offset} for E in self._batcherrors]
            Counts += self._arraydmlrowcounts
            Offset += len(Rows)
        (self._rowcount, self._batcherrors) = (Total, Errors)
        self._arraydmlrowcounts = Counts
        return self

    async def _executemany_block(self, operation: str, Rows: list) -> 'AsyncCursor':
        # A PL/SQL block's rows, one execute each (#2479); see
        # Cursor._executemany_block.
        Sizes = self._inputsizes
        # The input type handler sees the whole batch once, as it would for an
        # array execute, so each row arrives already bound through its Var.
        Typed = [self._typed_binds(operation, Row) for Row in Rows]
        (First, Rest) = self._handled_binds(Typed[0], Typed[1:])
        Rows = [First] + list(Rest or [])
        self._binds_handled = True
        try:
            for Offset, Row in enumerate(Rows):
                self._inputsizes = Sizes
                try:
                    await self._run(operation, Row)
                except DatabaseError as Exc:
                    self._inputsizes = ((), {})
                    Exc.offset = Offset
                    raise
        finally:
            self._binds_handled = False
        return self

    # --- Server-side scroll window helpers (#181), see seerdb.client.cursor.Cursor ---

    async def _scroll_to(self, Orientation: int, Desired: int) -> None:
        # Re-execute the open scrollable cursor at a position and take its batch
        # as the buffer (#181).
        Rows, Eof, ServerRowCount = await self._connection.scroll_fetch(
            self._scroll_cursor_id,
            Orientation,
            Desired,
            self._scroll_rowformat,
            Fetch=max(int(self.arraysize), 1),
            PrevRow=self._scroll_prev_row(),
        )
        self._scroll_landed(await self._resolve_rows(Rows), Eof, ServerRowCount)

    async def _scroll_refill(self) -> None:
        # Continue with orient CURRENT at the next absolute row (oracledb fetches
        # every batch as a positioned scroll re-execute, not a TTI_FETCH — #181).
        from seerdb.common.tns_consts import TNS_FETCH_ORIENTATION_CURRENT

        await self._scroll_to(TNS_FETCH_ORIENTATION_CURRENT, self._scroll_consumed + 1)

    async def fetchone(self) -> tuple | None:
        self._check_open()
        if self._description is None:
            raise InterfaceError('no result set; call execute() with a SELECT first')
        if self._row_index >= len(self._rows):
            if self._scroll_active and not self._scroll_eof:
                await self._scroll_refill()
            if self._row_index >= len(self._rows):
                return None
        Row = self._rows[self._row_index]
        self._row_index += 1
        if self._scroll_active:
            self._scroll_consumed = self._scroll_buf_min + self._row_index - 1
        if self._fetch_plan is not None:
            # The output type handler's conversions (#2458); see Cursor.fetchone.
            from seerdb.common.lob import LOB

            Row = list(Row)
            for I in lob_columns(self._fetch_plan):
                Cell = Row[I]
                if isinstance(Cell, LOB):
                    Row[I] = await Cell.aread()
            Row = apply_fetch_plan(self._fetch_plan, Row)
        if self._rowfactory is not None:
            return self._rowfactory(*Row)
        return tuple(Row)

    async def fetchmany(self, size: int | None = None) -> list[tuple]:
        if size is None:
            size = self.arraysize
        Out = []
        for _ in range(max(size, 0)):
            Row = await self.fetchone()
            if Row is None:
                break
            Out.append(Row)
        return Out

    async def fetchall(self) -> list[tuple]:
        Out = []
        while True:
            Row = await self.fetchone()
            if Row is None:
                break
            Out.append(Row)
        return Out

    async def fetch_df_all(self):
        """Fetch all remaining rows as a single ``pyarrow.Table`` (#162). Async
        mirror of `Cursor.fetch_df_all`; the rows are already buffered so this
        awaits nothing on the wire but stays async for API symmetry."""
        self._check_open()
        if self._description is None:
            raise InterfaceError('no result set; call execute() with a SELECT first')
        from seerdb.client.dataframe import build_table

        Rows = self._rows[self._row_index :]
        self._row_index = len(self._rows)
        return build_table(Rows, self._description)

    async def fetch_df_batches(self, size: int | None = None):
        """Yield the result set as ``pyarrow.Table`` batches of ``size`` rows
        (#162). Async generator mirror of `Cursor.fetch_df_batches`."""
        self._check_open()
        if self._description is None:
            raise InterfaceError('no result set; call execute() with a SELECT first')
        from seerdb.client.dataframe import build_table

        if size is None:
            size = self.arraysize
        size = max(int(size), 1)
        while self._row_index < len(self._rows):
            Rows = self._rows[self._row_index : self._row_index + size]
            self._row_index += len(Rows)
            yield build_table(Rows, self._description)

    async def scroll(self, value: int = 0, mode: str = 'relative') -> None:
        """Scroll the result-set cursor to a new position. See
        `seerdb.client.cursor.Cursor.scroll`. With scrollable=True the reposition is
        server-side and rows are fetched lazily (#181); otherwise it is a local
        move over the buffered result set (#161)."""
        self._check_open()
        if self._description is None:
            raise InterfaceError('no result set; call execute() with a SELECT first')
        if self._scroll_active:
            return await self._scroll_server(value, mode)
        return self._scroll_buffered(value, mode)

    async def _scroll_server(self, value: int, mode: str) -> None:
        # #181 server-side scroll: satisfied from the current buffer when it
        # holds the target, else a re-execute of the open cursor there.
        Target = self._scroll_target(value, mode)
        if Target is not None:
            await self._scroll_to(*Target)

    # ----- async iteration -----

    def __aiter__(self):
        return self

    async def __anext__(self):
        Row = await self.fetchone()
        if Row is None:
            raise StopAsyncIteration
        return Row

    # ----- async context manager -----

    async def __aenter__(self):
        return self

    async def __aexit__(self, exc_type, exc, tb):
        await self.close()
