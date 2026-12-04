# SPDX-FileCopyrightText: 2026 Peter Lemenkov <lemenkov@gmail.com>
# SPDX-License-Identifier: MIT
"""The sync and async clients' duplicated methods don't drift apart (#2919).

The sync connection and cursor and their async twins share many methods line
for line, apart from ``async`` and ``await``. Until each moves into the shared
logic, as a generator both sides drive, a fix made to one side only is a bug
waiting on the other. ``PAIRS`` records, for each method the two sides share
and that is at least 60% alike, a fingerprint of how they differ: the lines
that differ once ``async`` / ``await``, indentation, blank lines, comment-only
lines and the docstring are set aside.

- A change made to both sides leaves the fingerprint as it was.
- A change made to one side alters it, and the test names the method. Make the
  change on the other side too, or, if the difference is meant, record it.
- A method newly duplicated, or one moved into the shared logic, changes the
  set of methods, and is recorded the same way.

To record: ``python tests/test_sync_async_pairs.py`` prints ``PAIRS`` as it
should read, and the lines still duplicated.
"""

from __future__ import annotations

import ast
import difflib
import hashlib
import re
from pathlib import Path

_ROOT = Path(__file__).resolve().parent.parent / 'seerdb' / 'client'

# (sync module, its class, async module, its class)
_MODULES = {
    'connection': (
        'connection.py',
        'OracleConnect',
        'aconnection.py',
        'AsyncOracleConnect',
    ),
    'cursor': ('cursor.py', 'Cursor', 'acursor.py', 'AsyncCursor'),
}
_ALIKE = 0.6
_ASYNC_WORDS = re.compile(r'\b(?:await|async)\s+')


def _methods(path: Path, cls_name: str) -> dict[str, list[str]]:
    # Each method's lines, normalised: no indentation, blank or comment-only
    # line, docstring, or async / await. Read from the source text, so the
    # result is the same on every Python version.
    text = path.read_text(encoding='utf-8')
    source = text.splitlines()
    tree = ast.parse(text)
    found: dict[str, list[str]] = {}
    for node in tree.body:
        if not (isinstance(node, ast.ClassDef) and node.name == cls_name):
            continue
        for item in node.body:
            if not isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef)):
                continue
            skip: set[int] = set()
            first = item.body[0] if item.body else None
            if (
                isinstance(first, ast.Expr)
                and isinstance(first.value, ast.Constant)
                and isinstance(first.value.value, str)
            ):
                skip = set(range(first.lineno, (first.end_lineno or first.lineno) + 1))
            lines = []
            for number in range(item.lineno, (item.end_lineno or item.lineno) + 1):
                if number in skip:
                    continue
                line = _ASYNC_WORDS.sub('', source[number - 1].strip())
                if line and not line.startswith('#'):
                    lines.append(line)
            found[item.name] = lines
    return found


def _measure() -> tuple[dict[str, dict[str, str]], dict[str, int]]:
    # The fingerprint of each duplicated method, and the lines duplicated per
    # module pair (the sync side's, normalised).
    pairs: dict[str, dict[str, str]] = {}
    counts: dict[str, int] = {}
    for key, (sync_file, sync_cls, async_file, async_cls) in _MODULES.items():
        sync = _methods(_ROOT / sync_file, sync_cls)
        asyn = _methods(_ROOT / async_file, async_cls)
        pairs[key] = {}
        counts[key] = 0
        for name in sorted(set(sync) & set(asyn)):
            matcher = difflib.SequenceMatcher(
                None, sync[name], asyn[name], autojunk=False
            )
            if matcher.ratio() < _ALIKE:
                continue
            differ = []
            for tag, i1, i2, j1, j2 in matcher.get_opcodes():
                if tag != 'equal':
                    differ += ['-' + line for line in sync[name][i1:i2]]
                    differ += ['+' + line for line in asyn[name][j1:j2]]
            digest = hashlib.sha256('\n'.join(differ).encode('utf-8')).hexdigest()
            pairs[key][name] = digest[:12]
            counts[key] += len(sync[name])
    return pairs, counts


PAIRS: dict[str, dict[str, str]] = {
    'connection': {
        '__init__': 'b482e2964b9d',
        '_aq_deq_many': '80d545c57d79',
        '_aq_deq_one': '2f5c76b15863',
        '_aq_enq_many': '80d545c57d79',
        '_aq_enq_one': 'c46b81147d08',
        '_aq_request': 'b1206d4f1acd',
        '_arm_break_deadline': '2113a8b339e6',
        '_auth_info_pairs': '1e2d9c404dd1',
        '_close_cursor_later': 'e3b0c44298fc',
        '_collection_describe': 'f1bd8b195d36',
        '_confirm_lobops': 'e3b0c44298fc',
        '_connect_and_login': '849bdec3a3b4',
        '_connect_once': 'e3b0c44298fc',
        '_describe_object_type': '31f98ff9beb0',
        '_describe_object_type_uncached': 'b6f3f30ad4b2',
        '_describe_rowtype': 'c942b814b65f',
        '_drain_cursor': 'e3b0c44298fc',
        '_drive': '70e2ef53fc01',
        '_encode_pipeline_op': '49a9c4f4da0e',
        '_end_request': 'e3b0c44298fc',
        '_fast_auth_login': 'de0473c2f143',
        '_handle_response': 'b0e2c3ef9195',
        '_handle_rpa': '5fd1c5f92481',
        '_kerberos_rounds': 'b4548e0227b0',
        '_ltz_load': 'e3b0c44298fc',
        '_negotiate_ano': '53a229a50e07',
        '_negotiate_capabilities': 'dcfbe09b7426',
        '_next_data_packet': 'e3b0c44298fc',
        '_next_seq': '7f2a5cc162f1',
        '_object_type_layout': 'e3b0c44298fc',
        '_pipeline_recv_response': 'ed0b4f0ace04',
        '_pipeline_send_op': '7d7c35040fa1',
        '_plsql_collection_describe': '81cce0ffada8',
        '_raise_txn_reply_error': 'e3b0c44298fc',
        '_read_lob_response': '0cc616af6122',
        '_release_pooled_server': 'e3b0c44298fc',
        '_retry_without_negotiation_cache': 'fe0245feb84b',
        '_rowtype_oid': '503e5c96b79b',
        '_run_pipeline_pipelined': '1b6993d532aa',
        '_send_8i_oauth_phase2': '2d69627e72c3',
        '_send_8i_osesskey': 'e3b0c44298fc',
        '_send_break': '0da8807f2c3e',
        '_send_connect': 'e3b0c44298fc',
        '_send_external_auth': 'e3b0c44298fc',
        '_send_o3logon_phase2': 'e3b0c44298fc',
        '_send_token_auth': 'e3b0c44298fc',
        '_sessionless_switch': 'e3b0c44298fc',
        '_tpc_request': 'e3b0c44298fc',
        '_tpc_state': 'e3b0c44298fc',
        '_type_attr_rows': '7b42068b1e59',
        '_use_address': 'dbaf7f1f61f4',
        'begin_sessionless_transaction': 'e3b0c44298fc',
        'bfile_read': '0f74e686f73a',
        'bfile_read_native': 'beca1c25382b',
        'changepassword': 'bacd4b64df21',
        'close': '8a5464635a9e',
        'commit': '7b6e39ea4507',
        'connect': '041e9ca224b6',
        'create_temp_lob': 'e3b0c44298fc',
        'createlob': '931629f1bf4e',
        'direct_path_load': 'e3b0c44298fc',
        'execute': '8c8fde6bd7af',
        'fetch_all_rows': 'e3b0c44298fc',
        'fetch_more': 'e3b0c44298fc',
        'gettype': '4eee9f8f0977',
        'handle_login': '34fb18aa4db6',
        'lob_operation': 'e3b0c44298fc',
        'lob_read': 'f7047479ab0c',
        'lob_write': '738b84cffb07',
        'ping': 'e3b0c44298fc',
        'queue': 'e51a88e746b0',
        'recv': '26d2ba9345a8',
        'resume_sessionless_transaction': 'e3b0c44298fc',
        'rollback': 'e3b0c44298fc',
        'scroll_fetch': '628bbd2fe76f',
        'send': '238e8594d434',
        'suspend_sessionless_transaction': '3de991ddd712',
        'tpc_begin': '5acd6afe99b1',
        'tpc_commit': 'e3b0c44298fc',
        'tpc_end': 'e3b0c44298fc',
        'tpc_prepare': 'e3b0c44298fc',
        'tpc_recover': 'e3b0c44298fc',
        'tpc_rollback': '84d931fcd301',
        'write_temp_lob': 'e3b0c44298fc',
    },
    'cursor': {
        '_apply_result': 'fa7ba3b986f3',
        '_check_open': '8704e08b853c',
        '_executemany_arrow': '32249b87fe75',
        '_executemany_block': 'd5dcba15c382',
        '_promote_large_lob_binds': 'e3b0c44298fc',
        '_promote_lob_var_binds': 'e3b0c44298fc',
        '_release_scroll_cursor': '951a897e598a',
        '_resolve_cursor_binds': '646d6e1b187b',
        '_run': '7235868e7647',
        '_scroll_refill': '66393aa89f41',
        '_scroll_server': 'f0a05d9dfbf6',
        'arrayvar': '49f0d1b40820',
        'callfunc': 'e3b0c44298fc',
        'callproc': 'e3b0c44298fc',
        'close': 'e3b0c44298fc',
        'executemany': '32249b87fe75',
        'fetch_df_all': 'e3b0c44298fc',
        'fetch_df_batches': 'e3b0c44298fc',
        'fetchall': 'e3b0c44298fc',
        'fetchmany': 'e3b0c44298fc',
        'fetchone': '3bbebf980e5c',
        'nextset': '9b5ec5511b62',
        'parse': 'e3b0c44298fc',
        'scroll': 'e3b0c44298fc',
    },
}


def test_the_duplicated_methods_differ_as_recorded() -> None:
    (pairs, _) = _measure()
    problems = []
    for key in _MODULES:
        (now, then) = (pairs.get(key, {}), PAIRS.get(key, {}))
        for name in sorted(set(now) | set(then)):
            if name not in then:
                problems.append(f'{key}.{name}: newly duplicated')
            elif name not in now:
                problems.append(f'{key}.{name}: no longer duplicated')
            elif now[name] != then[name]:
                problems.append(f'{key}.{name}: changed on one side only?')
    assert not problems, (
        'The sync and async clients differ otherwise than recorded (#2919). '
        'Make the change on both sides; if the difference is meant, record it '
        'with `python tests/test_sync_async_pairs.py`.\n  ' + '\n  '.join(problems)
    )


if __name__ == '__main__':
    (pairs, counts) = _measure()
    print('PAIRS: dict[str, dict[str, str]] = {')
    for key, methods in pairs.items():
        print(f'    {key!r}: {{')
        for name, digest in methods.items():
            print(f'        {name!r}: {digest!r},')
        print('    },')
    print('}')
    for key, count in counts.items():
        print(f'# {key}: {len(pairs[key])} methods, {count} lines duplicated')
