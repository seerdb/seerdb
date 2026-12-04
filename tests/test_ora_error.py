# SPDX-FileCopyrightText: 2026 Peter Lemenkov <lemenkov@gmail.com>
# SPDX-License-Identifier: MIT
"""`exceptions.ora_error`: the exception a server's ORA code raises (#2917)."""

from seerdb.common.exceptions import (
    DatabaseError,
    IntegrityError,
    ProgrammingError,
    from_ora_code,
    ora_error,
)


def test_the_code_picks_the_class_and_stays_on_the_exception() -> None:
    exc = ora_error(1, 'ORA-00001: unique constraint (PYO.PK) violated')
    assert isinstance(exc, IntegrityError)
    assert exc.code == 1
    assert str(exc) == 'ORA-00001: unique constraint (PYO.PK) violated'
    assert type(ora_error(942)) is from_ora_code(942) is ProgrammingError


def test_a_reply_with_no_message_reads_as_the_bare_code() -> None:
    assert str(ora_error(942)) == 'ORA-00942'
    assert str(ora_error(942, None)) == 'ORA-00942'
    assert str(ora_error(942, '')) == 'ORA-00942'


def test_an_unmapped_code_is_a_database_error() -> None:
    exc = ora_error(99999, 'ORA-99999: made up')
    assert type(exc) is DatabaseError
    assert exc.code == 99999
