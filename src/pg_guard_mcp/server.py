"""MCP surface: tools, resources and prompts.

``create_server`` wires a :class:`~pg_guard_mcp.db.DatabaseBackend`, the AST guard and the audit
logger into an ``MCPServer`` (the v2 SDK's name for FastMCP). Tests pass a fake backend factory.
"""

from __future__ import annotations

import json
import time
from collections.abc import AsyncIterator, Awaitable, Callable, Iterator, Mapping
from contextlib import asynccontextmanager, contextmanager
from dataclasses import dataclass, field

import anyio
from mcp.server import MCPServer
from mcp.server.mcpserver.exceptions import ResourceError, ResourceNotFoundError, ToolError
from mcp.types import ToolAnnotations

from pg_guard_mcp import __version__
from pg_guard_mcp.analysis import build_performance_report, summarize_plan
from pg_guard_mcp.audit import AuditEvent, AuditLogger, sanitize_sql
from pg_guard_mcp.config import Settings
from pg_guard_mcp.db import DatabaseBackend, DatabaseError, PostgresBackend, Row
from pg_guard_mcp.guard import GuardError, GuardPolicy, GuardResult, SqlGuard
from pg_guard_mcp.models import (
    ColumnInfo,
    DescribeTableResult,
    ExplainResult,
    ForeignKeyInfo,
    IndexInfo,
    ListTablesResult,
    PerformanceReport,
    QueryResult,
    TableInfo,
)

SERVER_NAME = "pg-guard-mcp"
SENSITIVE_CACHE_TTL_S = 60.0
REDACTED = "[REDACTED]"
MAX_IDENTIFIER_LENGTH = 63

INSTRUCTIONS = """\
Read-only PostgreSQL inspector. Every query is parsed and validated before it runs, then executed
in a read-only transaction with a statement timeout.

- Start with the postgres://schema/overview resource or list_tables / describe_table.
- run_readonly_query accepts one SELECT. Results are capped at a row limit; if `truncated` is
  true, aggregate or filter instead of paging through raw rows.
- Columns marked `blocked` cannot be selected and SELECT * is refused on tables that contain
  them; list columns explicitly.
- explain_query shows the plan. Use it with inspect_performance_issues before proposing indexes.
- The server never writes. Propose DDL as text for a human to review and apply.
"""

READ_ONLY = ToolAnnotations(readOnlyHint=True, destructiveHint=False, idempotentHint=True)

BackendFactory = Callable[[Settings], DatabaseBackend]


def _default_backend_factory(settings: Settings) -> DatabaseBackend:
    return PostgresBackend(settings)


class SensitiveColumnCache:
    """Caches which tables contain blocked columns, read from the live catalog."""

    def __init__(self, ttl_s: float = SENSITIVE_CACHE_TTL_S) -> None:
        self._ttl = ttl_s
        self._value: dict[str, frozenset[str]] | None = None
        self._loaded_at = 0.0
        self._lock = anyio.Lock()

    async def get(
        self, backend: DatabaseBackend, names: frozenset[str]
    ) -> Mapping[str, frozenset[str]]:
        if not names:
            return {}
        async with self._lock:
            cached = self._value
            if cached is not None and time.monotonic() - self._loaded_at < self._ttl:
                return cached
            rows = await backend.sensitive_columns(sorted(names))
            found: dict[str, set[str]] = {}
            for row in rows:
                key = f"{row['schema_name']}.{row['table_name']}".lower()
                found.setdefault(key, set()).add(str(row["column_name"]).lower())
            self._value = {key: frozenset(cols) for key, cols in found.items()}
            self._loaded_at = time.monotonic()
            return self._value


@dataclass(slots=True)
class AppState:
    settings: Settings
    backend: DatabaseBackend
    guard: SqlGuard
    audit: AuditLogger
    sensitive: SensitiveColumnCache = field(default_factory=SensitiveColumnCache)
    _sessions: int = 0
    _lock: anyio.Lock = field(default_factory=anyio.Lock)

    async def acquire(self) -> None:
        async with self._lock:
            if self._sessions == 0:
                await self.backend.open()
            self._sessions += 1

    async def release(self) -> None:
        async with self._lock:
            self._sessions -= 1
            if self._sessions == 0:
                await self.backend.close()


def _validate_identifier(value: str, label: str) -> str:
    """Reject identifiers Postgres could never have; the value is still bound as a parameter."""
    name = value.strip()
    if not name or len(name) > MAX_IDENTIFIER_LENGTH or "\x00" in name:
        raise ToolError(f"Invalid {label}: must be 1-{MAX_IDENTIFIER_LENGTH} characters.")
    return name


def _split_table(table_name: str, default_schema: str) -> tuple[str, str]:
    if "." in table_name:
        schema, _, table = table_name.partition(".")
        return schema.strip().strip('"'), table.strip().strip('"')
    return default_schema, table_name.strip().strip('"')


def create_server(
    settings: Settings,
    *,
    backend_factory: BackendFactory | None = None,
    audit: AuditLogger | None = None,
) -> MCPServer[AppState]:
    """Build the MCP server. The backend is opened when the first session starts."""
    state = AppState(
        settings=settings,
        backend=(backend_factory or _default_backend_factory)(settings),
        guard=SqlGuard(GuardPolicy.from_settings(settings)),
        audit=audit or AuditLogger(),
    )
    blocked_tables = frozenset(settings.blocked_tables)
    blocked_names = state.guard.blocked_column_names

    @asynccontextmanager
    async def lifespan(_: MCPServer[AppState]) -> AsyncIterator[AppState]:
        await state.acquire()
        try:
            yield state
        finally:
            await state.release()

    mcp: MCPServer[AppState] = MCPServer(
        SERVER_NAME,
        title="PostgreSQL Guard",
        version=__version__,
        instructions=INSTRUCTIONS,
        lifespan=lifespan,
        log_level=None,  # logging is configured by the CLI: JSON lines on stderr
    )

    # Helpers

    def is_blocked_table(schema: str, table: str) -> bool:
        return f"{schema}.{table}".lower() in blocked_tables or table.lower() in blocked_tables

    def is_blocked_column(schema: str, table: str, column: str) -> bool:
        col, tbl = column.lower(), table.lower()
        entries = settings.blocked_columns
        return (
            col in entries
            or f"{tbl}.{col}" in entries
            or f"{schema.lower()}.{tbl}.{col}" in entries
        )

    @contextmanager
    def tool_errors(event: AuditEvent) -> Iterator[None]:
        """Map anticipated failures to ToolError so the agent sees an actionable message."""
        try:
            yield
        except GuardError as error:
            event.reject(f"{error.code}: {error.reason}")
            raise ToolError(f"Rejected by SQL guard ({error.code}): {error.reason}") from error
        except DatabaseError as error:
            event.fail(str(error))
            raise ToolError(str(error)) from error
        except ToolError as error:
            event.fail(str(error))
            raise

    async def guarded(sql: str, *, apply_limit: bool, event: AuditEvent) -> GuardResult:
        # Pass 1 needs no database: statement shape, functions, tables, named columns. Anything
        # rejected here never causes a round trip, even when the database is down.
        state.guard.validate(sql, sensitive_columns={}, apply_limit=False)
        # Pass 2 adds the live catalog so `*` and whole-row references over tables that contain
        # blocked columns are refused.
        sensitive = await state.sensitive.get(state.backend, blocked_names)
        result = state.guard.validate(sql, sensitive_columns=sensitive, apply_limit=apply_limit)
        event.guard = "allowed"
        event.extra["tables"] = list(result.tables)
        return result

    # Tools

    @mcp.tool(annotations=READ_ONLY)
    async def list_tables(schema: str = "public") -> ListTablesResult:
        """List tables and views in a schema with estimated row counts and on-disk size.

        Args:
            schema: Schema to list. Defaults to "public".
        """
        schema = _validate_identifier(schema, "schema")
        with state.audit.record("list_tables", f"schema={schema}") as event, tool_errors(event):
            rows = await state.backend.list_tables(schema)
            event.row_count = len(rows)
            tables = [
                TableInfo(**row, blocked=is_blocked_table(schema, str(row["name"]))) for row in rows
            ]
            return ListTablesResult(schema_name=schema, tables=tables)

    @mcp.tool(annotations=READ_ONLY)
    async def describe_table(table_name: str, schema: str = "public") -> DescribeTableResult:
        """Describe a table: columns, types, nullability, defaults, keys and indexes.

        Columns blocked by policy are listed with `blocked: true` so you know not to select them.

        Args:
            table_name: Table name; "schema.table" is also accepted.
            schema: Schema containing the table. Defaults to "public".
        """
        schema, table = _split_table(table_name, schema)
        schema = _validate_identifier(schema, "schema")
        table = _validate_identifier(table, "table name")
        action = f"table={schema}.{table}"
        with state.audit.record("describe_table", action) as event, tool_errors(event):
            if is_blocked_table(schema, table):
                event.reject("blocked_table")
                raise ToolError(f"Table {schema}.{table} is blocked by policy.")
            details = await state.backend.table_details(schema, table)
            if details is None:
                raise ToolError(f"Table {schema}.{table} not found.")
            columns = []
            for row in details.columns:
                blocked = is_blocked_column(schema, table, str(row["name"]))
                columns.append(
                    ColumnInfo(
                        name=row["name"],
                        data_type=row["data_type"],
                        nullable=row["nullable"],
                        default=None if blocked else row.get("default"),
                        comment=row.get("comment"),
                        blocked=blocked,
                    )
                )
            event.row_count = len(columns)
            return DescribeTableResult(
                schema_name=schema,
                table=table,
                kind=details.header["kind"],
                estimated_rows=details.header["estimated_rows"],
                columns=columns,
                primary_key=details.primary_key,
                foreign_keys=[ForeignKeyInfo(**fk) for fk in details.foreign_keys],
                indexes=[IndexInfo(**ix) for ix in details.indexes],
            )

    @mcp.tool(annotations=READ_ONLY)
    async def run_readonly_query(sql: str) -> QueryResult:
        """Run one read-only SELECT and return columns and rows as JSON.

        The query is parsed and validated first (single SELECT, no writes, no dangerous
        functions, no blocked tables or columns), a row limit is enforced, and it runs in a
        read-only transaction with a statement timeout.

        Args:
            sql: A single PostgreSQL SELECT statement.
        """
        with (
            state.audit.record("run_readonly_query", sanitize_sql(sql)) as event,
            tool_errors(event),
        ):
            result = await guarded(sql, apply_limit=True, event=event)
            max_rows = settings.max_rows
            started = time.perf_counter()
            raw = await state.backend.run_query(result.execution_sql, max_rows + 1)
            elapsed = (time.perf_counter() - started) * 1000

            rows = raw.rows
            truncated = result.guard_controls_limit and len(rows) > max_rows
            rows = rows[:max_rows]

            # Defense in depth: scrub any result column whose name is blocked, however it got
            # there (aliasing tricks the guard missed, views, functions returning records).
            redact = [i for i, name in enumerate(raw.columns) if name.lower() in blocked_names]
            if redact:
                rows = [[REDACTED if i in redact else v for i, v in enumerate(r)] for r in rows]
                event.extra["redacted_columns"] = [raw.columns[i] for i in redact]

            event.row_count = len(rows)
            return QueryResult(
                columns=raw.columns,
                rows=rows,
                row_count=len(rows),
                truncated=truncated,
                execution_ms=round(elapsed, 2),
                executed_sql=result.sql,
                limit_applied=result.limit_applied,
                redacted_columns=[raw.columns[i] for i in redact],
            )

    @mcp.tool(annotations=READ_ONLY)
    async def explain_query(sql: str, analyze: bool = False) -> ExplainResult:
        """Show the execution plan for a SELECT, with a summary of costs and sequential scans.

        Runs EXPLAIN (FORMAT JSON, BUFFERS). With analyze=true the query is actually executed
        (still read-only, rolled back and time-limited) to get real row counts and timings;
        this requires the server to be started with ALLOW_EXPLAIN_ANALYZE=true.

        Args:
            sql: A single PostgreSQL SELECT statement.
            analyze: Execute the query to collect actual timings. Off by default.
        """
        action = f"analyze={analyze} {sanitize_sql(sql)}"
        with state.audit.record("explain_query", action) as event, tool_errors(event):
            if analyze and not settings.allow_explain_analyze:
                event.reject("explain_analyze_disabled")
                raise ToolError(
                    "EXPLAIN ANALYZE executes the query and is disabled on this server. Retry "
                    "with analyze=false, or ask the operator to set ALLOW_EXPLAIN_ANALYZE=true."
                )
            # A plain EXPLAIN never executes, so a LIMIT would only distort the plan. ANALYZE
            # does execute, so it gets the same row cap as run_readonly_query.
            result = await guarded(sql, apply_limit=analyze, event=event)
            plan = await state.backend.explain(result.execution_sql, analyze=analyze)
            try:
                summary = summarize_plan(plan)
            except ValueError as error:
                raise ToolError(f"Could not interpret the plan: {error}") from error
            event.extra["total_cost"] = summary.total_cost
            return ExplainResult(
                analyzed=analyze, executed_sql=result.sql, summary=summary, plan=plan
            )

    @mcp.tool(annotations=READ_ONLY)
    async def inspect_performance_issues(schema: str = "public") -> PerformanceReport:
        """Find likely performance problems from PostgreSQL statistics.

        Flags tables dominated by sequential scans, foreign keys without a supporting index,
        unused and duplicate indexes, and tables with heavy dead-tuple bloat, each with a
        suggested fix for a human to review.

        Args:
            schema: Schema to inspect. Defaults to "public".
        """
        schema = _validate_identifier(schema, "schema")
        action = f"schema={schema}"
        with (
            state.audit.record("inspect_performance_issues", action) as event,
            tool_errors(event),
        ):
            table_stats = await state.backend.table_stats(schema)
            index_stats = await state.backend.index_stats(schema)
            missing = await state.backend.missing_fk_indexes(schema)
            report = build_performance_report(schema, table_stats, index_stats, missing)
            event.row_count = report.issue_count
            return report

    # Resources

    async def read_resource(name: str, action: str, build: Callable[[], Awaitable[str]]) -> str:
        with state.audit.record(f"resource:{name}", action) as event:
            try:
                value = await build()
            except DatabaseError as error:
                event.fail(str(error))
                raise ResourceError(str(error)) from error
            except ResourceError as error:
                event.fail(str(error))
                raise
            return value

    @mcp.resource(
        "postgres://schema/overview",
        name="schema_overview",
        title="Schema overview",
        mime_type="text/markdown",
    )
    async def schema_overview() -> str:
        """Compact markdown map of every table, its columns and foreign-key relationships."""
        schema = settings.default_schema

        async def build() -> str:
            columns = await state.backend.schema_columns(schema)
            fks = await state.backend.schema_foreign_keys(schema)
            return render_schema_overview(schema, columns, fks, blocked_tables, is_blocked_column)

        return await read_resource("schema_overview", f"schema={schema}", build)

    @mcp.resource(
        "postgres://table/{table_name}/schema",
        name="table_schema",
        title="Table schema",
        mime_type="text/markdown",
    )
    async def table_schema(table_name: str) -> str:
        """Detailed column, key and index definitions for one table."""
        schema, table = _split_table(table_name, settings.default_schema)

        async def build() -> str:
            if is_blocked_table(schema, table):
                raise ResourceError(f"Table {schema}.{table} is blocked by policy.")
            details = await state.backend.table_details(schema, table)
            if details is None:
                raise ResourceNotFoundError(f"Table {schema}.{table} not found.")
            lines = [f"# {schema}.{table} ({details.header['kind']})", ""]
            lines.append(f"Estimated rows: {details.header['estimated_rows']}")
            lines += [
                "",
                "## Columns",
                "",
                "| column | type | null | default |",
                "|---|---|---|---|",
            ]
            for col in details.columns:
                blocked = is_blocked_column(schema, table, str(col["name"]))
                default = "" if blocked else (col.get("default") or "")
                flag = " (blocked)" if blocked else ""
                null = "yes" if col["nullable"] else "no"
                lines.append(f"| {col['name']}{flag} | {col['data_type']} | {null} | {default} |")
            pk = ", ".join(details.primary_key) or "none"
            lines += ["", f"Primary key: {pk}", "", "## Foreign keys", ""]
            if details.foreign_keys:
                lines += [f"- {fk['name']}: {fk['definition']}" for fk in details.foreign_keys]
            else:
                lines.append("none")
            lines += ["", "## Indexes", ""]
            for ix in details.indexes:
                scans = "n/a" if ix.get("scans") is None else ix["scans"]
                lines.append(f"- `{ix['definition']}` ({ix['size_bytes']} bytes, scans: {scans})")
            return "\n".join(lines) + "\n"

        return await read_resource("table_schema", f"table={schema}.{table}", build)

    @mcp.resource(
        "postgres://health/stats",
        name="health_stats",
        title="Database health",
        mime_type="application/json",
    )
    async def health_stats() -> str:
        """Server version, connections, cache hit ratios and the largest tables."""

        async def build() -> str:
            health = await state.backend.health()
            top = await state.backend.top_tables(10)
            payload = {
                **health,
                "guard": {
                    "max_rows": settings.max_rows,
                    "statement_timeout_ms": settings.statement_timeout_ms,
                    "allow_explain_analyze": settings.allow_explain_analyze,
                    "blocked_tables": sorted(blocked_tables),
                    "blocked_columns": settings.blocked_columns,
                },
                "top_tables_by_size": top,
            }
            return json.dumps(payload, default=str, indent=2)

        return await read_resource("health_stats", "health", build)

    # Prompts

    @mcp.prompt(title="Diagnose a slow query")
    def diagnose_slow_query(sql: str) -> str:
        """Step-by-step workflow to find why a query is slow and propose a fix."""
        return f"""You are diagnosing a slow PostgreSQL query. Work through these steps in order, \
using the pg-guard tools. Do not run any DDL; the server is read-only, so present index or \
schema changes as SQL for a human to review.

Query:
```sql
{sql.strip()}
```

1. Identify every table the query touches. For each, call `describe_table` (or read \
`postgres://table/<name>/schema`) and note existing indexes, primary keys and foreign keys.
2. Call `explain_query` with analyze=false. Record total cost, the node types, every Seq Scan \
with its filter, and the warnings in the summary.
3. If the server allows it and the query is safe to execute, call `explain_query` with \
analyze=true to compare estimated and actual rows. Large gaps point to stale statistics.
4. Call `inspect_performance_issues` for the schema and check whether any finding \
(missing foreign-key index, high sequential-scan ratio, dead-tuple bloat) involves these tables.
5. Propose concrete fixes, most impactful first:
   - an index (exact `CREATE INDEX CONCURRENTLY ...` statement, with column order justified by \
the filter and sort), and/or
   - a query rewrite (show the rewritten SQL and explain why the planner will prefer it).
6. For each proposed rewrite, call `explain_query` on the new SQL and report the cost change. \
State the expected effect of each index based on the plan, and say what you could not verify.
"""

    @mcp.prompt(title="Audit schema design")
    def audit_schema_design(schema: str = "public") -> str:
        """Review a schema for normalization problems, missing indexes and bloat."""
        return f"""Audit the design of the PostgreSQL schema "{schema}" using the pg-guard \
tools and resources. The server is read-only: report findings and proposed DDL as text.

1. Read `postgres://schema/overview` for the table, column and foreign-key map. Call \
`list_tables` with schema="{schema}" for row counts and sizes.
2. Normalization and modelling: look for repeated groups of columns, columns that look \
derived or denormalized, missing foreign keys between obviously related columns (for example \
`*_id` columns without a constraint), inconsistent types for the same concept, and nullable \
columns that should be NOT NULL.
3. Call `inspect_performance_issues` with schema="{schema}". For every foreign key without a \
supporting index, decide whether it is queried or used in cascading deletes, and propose an \
index if so.
4. Review index hygiene: duplicate and unused indexes (weigh write cost against reads), and \
whether large tables have indexes matching their likely access paths.
5. Check bloat: tables with a high dead-tuple ratio and when they were last vacuumed.
6. Note sensitive data: columns marked `blocked` in `describe_table` and whether they should \
live in a separate table with tighter grants.

Finish with a prioritized list (high / medium / low) of findings, each with evidence from the \
tools and a concrete remediation.
"""

    return mcp


def render_schema_overview(
    schema: str,
    columns: list[Row],
    foreign_keys: list[Row],
    blocked_tables: frozenset[str],
    is_blocked_column: Callable[[str, str, str], bool],
) -> str:
    """Render the schema map as compact markdown: one line per table plus a relationship list."""
    tables: dict[str, list[str]] = {}
    kinds: dict[str, str] = {}
    for col in columns:
        table = str(col["table_name"])
        kinds[table] = str(col.get("kind", "table"))
        name = str(col["name"])
        parts = [name, str(col["data_type"])]
        if col.get("is_primary_key"):
            parts.append("PK")
        if not col.get("nullable", True):
            parts.append("NOT NULL")
        if is_blocked_column(schema, table, name):
            parts.append("BLOCKED")
        tables.setdefault(table, []).append(" ".join(parts))

    lines = [f"# Schema `{schema}`", "", f"{len(tables)} relations.", ""]
    for table, cols in tables.items():
        blocked = table.lower() in blocked_tables or f"{schema}.{table}".lower() in blocked_tables
        suffix = " (BLOCKED)" if blocked else ""
        kind = "" if kinds[table] == "table" else f" [{kinds[table]}]"
        lines.append(f"- **{table}**{kind}{suffix}: {', '.join(cols)}")
    lines += ["", "## Relationships", ""]
    if foreign_keys:
        for fk in foreign_keys:
            src = f"{fk['table_name']}({', '.join(fk['columns'])})"
            dst = f"{fk['referenced_table']}({', '.join(fk['referenced_columns'])})"
            lines.append(f"- {src} -> {dst}")
    else:
        lines.append("none")
    return "\n".join(lines) + "\n"
