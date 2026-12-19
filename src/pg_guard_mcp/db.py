"""Database access layer.

The server never talks to psycopg directly; it goes through the :class:`DatabaseBackend`
protocol. :class:`PostgresBackend` is the production implementation. Tests substitute an
in-memory fake so the MCP protocol suite runs without a database.

Every statement, including the server's own catalog queries, runs inside a transaction that is

* started ``READ ONLY`` (the pool sets ``read_only`` on each connection, so psycopg issues
  ``BEGIN READ ONLY``) and re-asserted with ``SET LOCAL TRANSACTION READ ONLY``;
* bounded by ``SET LOCAL statement_timeout`` and ``idle_in_transaction_session_timeout``;
* pinned to ``search_path = pg_catalog, <default schema>`` so unqualified names cannot be
  hijacked by objects in other schemas;
* always rolled back, never committed.
"""

from __future__ import annotations

import base64
import math
from collections.abc import AsyncIterator, Mapping, Sequence
from contextlib import asynccontextmanager
from dataclasses import dataclass
from datetime import date, datetime, time, timedelta
from decimal import Decimal
from ipaddress import (
    IPv4Address,
    IPv4Interface,
    IPv4Network,
    IPv6Address,
    IPv6Interface,
    IPv6Network,
)
from typing import Any, Protocol
from uuid import UUID

import psycopg
from psycopg import AsyncConnection, sql
from psycopg.rows import dict_row, tuple_row
from psycopg_pool import AsyncConnectionPool, PoolTimeout

from pg_guard_mcp import catalog
from pg_guard_mcp.config import Settings

Row = dict[str, Any]
MAX_BINARY_PREVIEW_BYTES = 64


class DatabaseError(Exception):
    """A database failure whose message is safe to return to the agent."""


class QueryTimeoutError(DatabaseError):
    pass


class DatabaseUnavailableError(DatabaseError):
    pass


@dataclass(frozen=True, slots=True)
class RawResult:
    columns: list[str]
    rows: list[list[Any]]


@dataclass(frozen=True, slots=True)
class TableDetails:
    header: Row
    columns: list[Row]
    primary_key: list[str]
    foreign_keys: list[Row]
    indexes: list[Row]


class DatabaseBackend(Protocol):
    """Everything the MCP layer needs from a database."""

    async def open(self) -> None: ...

    async def run_query(self, query: str, max_rows: int) -> RawResult: ...

    async def explain(self, query: str, *, analyze: bool) -> list[dict[str, Any]]: ...

    async def list_tables(self, schema: str) -> list[Row]: ...

    async def table_details(self, schema: str, table: str) -> TableDetails | None: ...

    async def schema_columns(self, schema: str) -> list[Row]: ...

    async def schema_foreign_keys(self, schema: str) -> list[Row]: ...

    async def sensitive_columns(self, names: Sequence[str]) -> list[Row]: ...

    async def table_stats(self, schema: str) -> list[Row]: ...

    async def index_stats(self, schema: str) -> list[Row]: ...

    async def missing_fk_indexes(self, schema: str) -> list[Row]: ...

    async def health(self) -> Row: ...

    async def top_tables(self, limit: int) -> list[Row]: ...

    async def close(self) -> None: ...


def to_jsonable(value: Any) -> Any:
    """Convert a value loaded by psycopg into something ``json.dumps`` accepts losslessly enough."""
    if value is None or isinstance(value, (bool, int, str)):
        return value
    if isinstance(value, float):
        return value if math.isfinite(value) else str(value)
    if isinstance(value, Decimal):
        if not value.is_finite():
            return str(value)
        if value == value.to_integral_value() and abs(value) < 2**53:
            return int(value)
        return float(value) if abs(value) < 1e15 else str(value)
    if isinstance(value, (datetime, date, time)):
        return value.isoformat()
    if isinstance(value, timedelta):
        return f"{value.total_seconds()}s"
    if isinstance(value, (bytes, bytearray, memoryview)):
        raw = bytes(value)
        preview = base64.b64encode(raw[:MAX_BINARY_PREVIEW_BYTES]).decode("ascii")
        return {"type": "bytes", "length": len(raw), "base64_preview": preview}
    if isinstance(
        value,
        (UUID, IPv4Address, IPv6Address, IPv4Network, IPv6Network, IPv4Interface, IPv6Interface),
    ):
        return str(value)
    if isinstance(value, Mapping):
        return {str(k): to_jsonable(v) for k, v in value.items()}
    if isinstance(value, (list, tuple, set, frozenset)):
        return [to_jsonable(v) for v in value]
    return str(value)


def _translate_error(error: Exception, timeout_ms: int) -> DatabaseError:
    if isinstance(error, PoolTimeout):
        return DatabaseUnavailableError(
            "Database unavailable: no connection could be obtained from the pool in time."
        )
    if isinstance(error, psycopg.errors.QueryCanceled):
        return QueryTimeoutError(
            f"Query cancelled: it exceeded the statement_timeout of {timeout_ms} ms."
        )
    if isinstance(error, psycopg.errors.ReadOnlySqlTransaction):
        return DatabaseError(
            "PostgreSQL blocked a write inside the read-only transaction: "
            f"{error.diag.message_primary}"
        )
    if isinstance(error, psycopg.OperationalError) and error.sqlstate is None:
        # Connection-level failures can echo host names; keep the message generic.
        return DatabaseUnavailableError("Database unavailable: connection failed.")
    if isinstance(error, psycopg.Error):
        primary = error.diag.message_primary or str(error).splitlines()[0]
        state = f" [{error.sqlstate}]" if error.sqlstate else ""
        return DatabaseError(f"PostgreSQL error{state}: {primary}")
    return DatabaseError(f"Database error: {type(error).__name__}")


class PostgresBackend:
    """psycopg 3 async implementation backed by a connection pool."""

    def __init__(self, settings: Settings) -> None:
        self._timeout_ms = settings.statement_timeout_ms
        self._schema = settings.default_schema
        self._pool_timeout = settings.pool_timeout_s
        self._pool: AsyncConnectionPool[AsyncConnection[Row]] = AsyncConnectionPool(
            conninfo=settings.database_url.get_secret_value(),
            min_size=settings.pool_min_size,
            max_size=settings.pool_max_size,
            timeout=settings.pool_timeout_s,
            open=False,
            configure=self._configure_connection,
            connection_class=AsyncConnection[Row],
            kwargs={
                "row_factory": dict_row,
                "autocommit": False,
                "prepare_threshold": None,
                "application_name": "pg-guard-mcp",
                "connect_timeout": max(1, int(settings.pool_timeout_s)),
            },
            name="pg-guard-mcp",
        )

    @staticmethod
    async def _configure_connection(conn: AsyncConnection[Row]) -> None:
        await conn.set_read_only(True)
        await conn.set_autocommit(False)

    async def open(self) -> None:
        # Do not wait: the MCP server should start even if the database is down, and report
        # the failure per tool call instead of crashing the client's server process.
        await self._pool.open(wait=False)

    async def close(self) -> None:
        await self._pool.close()

    @asynccontextmanager
    async def _readonly_cursor(
        self, timeout_ms: int | None = None
    ) -> AsyncIterator[psycopg.AsyncCursor[Row]]:
        timeout = timeout_ms or self._timeout_ms
        try:
            async with (
                self._pool.connection(timeout=self._pool_timeout) as conn,
                conn.transaction(force_rollback=True),
                conn.cursor() as cur,
            ):
                await cur.execute("SET LOCAL TRANSACTION READ ONLY")
                await cur.execute(
                    "SELECT set_config('statement_timeout', %(t)s, true),"
                    " set_config('idle_in_transaction_session_timeout', %(i)s, true)",
                    {"t": f"{timeout}ms", "i": f"{timeout * 2}ms"},
                )
                await cur.execute(
                    sql.SQL("SET LOCAL search_path TO pg_catalog, {}").format(
                        sql.Identifier(self._schema)
                    )
                )
                yield cur
        except DatabaseError:
            raise
        except (psycopg.Error, PoolTimeout) as error:
            raise _translate_error(error, timeout) from error

    async def _fetch(self, query: str, params: Mapping[str, Any] | None = None) -> list[Row]:
        async with self._readonly_cursor() as cur:
            await cur.execute(query, params)
            return await cur.fetchall()

    async def run_query(self, query: str, max_rows: int) -> RawResult:
        # A second cursor on the same connection and transaction, with tuple rows so duplicate
        # column names from joins (two `id` columns, say) keep every value.
        async with (
            self._readonly_cursor() as setup_cur,
            setup_cur.connection.cursor(row_factory=tuple_row) as cur,
        ):
            # No params: psycopg leaves `%` in the agent's SQL alone.
            await cur.execute(query)
            columns = [col.name for col in cur.description or []]
            records = await cur.fetchmany(max_rows)
        rows = [[to_jsonable(value) for value in record] for record in records]
        return RawResult(columns=columns, rows=rows)

    async def explain(self, query: str, *, analyze: bool) -> list[dict[str, Any]]:
        options = "FORMAT JSON, BUFFERS, SETTINGS"
        if analyze:
            options = "ANALYZE, TIMING, " + options
        rows = await self._fetch(f"EXPLAIN ({options}) {query}")
        if not rows:
            raise DatabaseError("EXPLAIN returned no plan.")
        plan = next(iter(rows[0].values()))
        if not isinstance(plan, list):
            raise DatabaseError("EXPLAIN returned an unexpected format.")
        return plan

    async def list_tables(self, schema: str) -> list[Row]:
        return await self._fetch(catalog.LIST_TABLES, {"schema": schema})

    async def table_details(self, schema: str, table: str) -> TableDetails | None:
        async with self._readonly_cursor() as cur:
            await cur.execute(catalog.TABLE_HEADER, {"schema": schema, "table": table})
            header = await cur.fetchone()
            if header is None:
                return None
            params = {"oid": header["oid"]}
            await cur.execute(catalog.TABLE_COLUMNS, params)
            columns = await cur.fetchall()
            await cur.execute(catalog.TABLE_PRIMARY_KEY, params)
            primary_key = [row["name"] for row in await cur.fetchall()]
            await cur.execute(catalog.TABLE_FOREIGN_KEYS, params)
            foreign_keys = await cur.fetchall()
            await cur.execute(catalog.TABLE_INDEXES, params)
            indexes = await cur.fetchall()
        return TableDetails(header, columns, primary_key, foreign_keys, indexes)

    async def schema_columns(self, schema: str) -> list[Row]:
        return await self._fetch(catalog.SCHEMA_COLUMNS, {"schema": schema})

    async def schema_foreign_keys(self, schema: str) -> list[Row]:
        return await self._fetch(catalog.SCHEMA_FOREIGN_KEYS, {"schema": schema})

    async def sensitive_columns(self, names: Sequence[str]) -> list[Row]:
        if not names:
            return []
        return await self._fetch(catalog.SENSITIVE_COLUMNS, {"names": list(names)})

    async def table_stats(self, schema: str) -> list[Row]:
        return await self._fetch(catalog.TABLE_STATS, {"schema": schema})

    async def index_stats(self, schema: str) -> list[Row]:
        return await self._fetch(catalog.INDEX_STATS, {"schema": schema})

    async def missing_fk_indexes(self, schema: str) -> list[Row]:
        return await self._fetch(catalog.MISSING_FK_INDEXES, {"schema": schema})

    async def health(self) -> Row:
        rows = await self._fetch(catalog.HEALTH)
        return rows[0] if rows else {}

    async def top_tables(self, limit: int) -> list[Row]:
        return await self._fetch(catalog.TOP_TABLES_BY_SIZE, {"limit": limit})
