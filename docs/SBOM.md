<!-- SPDX-FileCopyrightText: 2026 Peter Lemenkov <lemenkov@gmail.com> -->
<!-- SPDX-License-Identifier: MIT -->

# Bill of materials

What seerdb depends on, and under what licenses, so you know exactly what you
are running. This page complements the project's
[REUSE](https://reuse.software/) licensing, which records the license of each
file seerdb *itself* ships: a bill of materials instead records the
*third-party components* seerdb pulls in or runs against.

There are two tiers, and they are tracked differently because they are obtained
differently.

## Tier 1 — the Python package and its dependencies

These are installed by `pip` as part of seerdb. The authoritative, exact list
for a given release is a **CycloneDX** SBOM
([ECMA-424](https://ecma-international.org/publications-and-standards/standards/ecma-424/)),
generated from the released wheel with **every extra installed** and attached to
each [GitHub Release](https://github.com/seerdb/seerdb/releases) as
`seerdb-<version>.cdx.json`. It lists the full closure — direct *and* transitive
dependencies — with the resolved versions and the license from each package's
metadata.

The direct dependencies, with the version constraint seerdb declares in
`pyproject.toml` and the component's license, are:

| Component | Extra | Constraint | License (SPDX) |
| --- | --- | --- | --- |
| [pycryptodome](https://pypi.org/project/pycryptodome/) | core | (unpinned) | `BSD-2-Clause AND Unlicense AND MIT` |
| [tzdata](https://pypi.org/project/tzdata/) | core | (unpinned) | `Apache-2.0` |
| [pyarrow](https://pypi.org/project/pyarrow/) | core | (unpinned) | `Apache-2.0` |
| [cryptography](https://pypi.org/project/cryptography/) | `wallet`, `token` | `>=3.3` | `Apache-2.0 OR BSD-3-Clause` |
| [gssapi](https://pypi.org/project/gssapi/) | `kerberos` | `>=1.7` | `ISC` |
| [psycopg[binary]](https://pypi.org/project/psycopg/) | `mirror` | `>=3.2` | `LGPL-3.0-only` |
| [websockets](https://pypi.org/project/websockets/) | `ws` | `>=13` | `BSD-3-Clause` |

The core three install with `pip install seerdb`; each extra pulls in its row
only when requested (`pip install "seerdb[mirror]"`, and so on). Transitive
dependencies — for example `cffi` and `pycparser` behind `cryptography` — are
not listed here but are in the generated SBOM.

seerdb requires **Python >= 3.10**.

### Regenerating the SBOM locally

```sh
python -m venv /tmp/sbomenv
/tmp/sbomenv/bin/pip install ".[wallet,token,kerberos,mirror,ws]"
pip install cyclonedx-bom
cyclonedx-py environment /tmp/sbomenv --output-format JSON -o seerdb.cdx.json
```

This is exactly what the release workflow (`.github/workflows/release.yml`)
runs, against the built wheel rather than the source tree.

## Tier 2 — the Mirror's database-side components

The [Mirror](MIRROR.md)'s PostgreSQL backend runs against a PostgreSQL server
with a few extensions installed **in that database**. seerdb does not bundle or
`pip install` them — they are part of the database you point the Mirror at — so
no Python SBOM can see them. A reference deployment installs them from
[`examples/mirror-pg.Dockerfile`](../examples/mirror-pg.Dockerfile), which holds
the exact pins; the table below records the current pins and their licenses.
docs/MIRROR.md's *By PostgreSQL version* says what each supported server does.

| Component | Role | Version (CI pin) | Minimum | License (SPDX) |
| --- | --- | --- | --- | --- |
| [PostgreSQL](https://www.postgresql.org/) | the backend database | 19.0 | 16 | `PostgreSQL` |
| [orafce](https://github.com/orafce/orafce) | Oracle-compatible SQL functions | 4.17.1 | — | `0BSD` |
| [pgvector](https://github.com/pgvector/pgvector) | `VECTOR` type support (#1708) | 0.8.7 | — | `PostgreSQL` |
| [plpgsql_check](https://github.com/okbob/plpgsql_check) | PL/pgSQL checks used by the translator | 2.10.16 | — | `MIT` |

The minimum is given where it is a policy floor (PostgreSQL 16); the extensions
track their newest release, pinned exactly in the Dockerfile. `pgvector` and
`plpgsql_check` are installed only where the server has them, and the Mirror
runs without them at a reduced surface — see docs/MIRROR.md.

## Companion, not a dependency

The [`sqlalchemy-seerdb`](https://github.com/seerdb/sqlalchemy-seerdb) dialect is
a *downstream companion*: it depends on seerdb, not the other way round. It
releases on its own schedule and is not part of seerdb's bill of materials.
