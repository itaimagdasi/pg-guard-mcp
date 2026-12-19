"""AST-based SQL guard.

Every statement an agent submits is parsed with sqlglot (PostgreSQL dialect) and checked
against an allowlist before it reaches the database:

* exactly one statement, and it must be a ``SELECT`` or a set operation of ``SELECT``s;
* no data-modifying, DDL, session, locking or ``SELECT ... INTO`` nodes anywhere in the tree,
  which covers data-modifying CTEs and subqueries;
* no calls to functions on the denylist (sleep, file access, backend signalling, large objects,
  sequence mutation, ``*_to_xml`` table dumpers, ...), whether sqlglot parsed them as typed
  functions or as ``Anonymous`` calls;
* no references to blocked tables, blocked columns or system catalogs;
* no ``*`` expansion or whole-row reference over a table known to contain blocked columns;
* the outermost query gets a row limit no larger than ``max_rows``.

The guard is one layer. The database layer independently runs everything in a read-only
transaction with a statement timeout, and the README recommends a read-only role as well.
"""

from __future__ import annotations

import logging
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from enum import StrEnum

import sqlglot
from sqlglot import exp
from sqlglot.errors import SqlglotError

from pg_guard_mcp.config import Settings

# sqlglot warns (via logging) when it falls back to an opaque Command node. We reject those
# anyway, so the warning is noise on stderr.
logging.getLogger("sqlglot").setLevel(logging.ERROR)

DIALECT = "postgres"

BLOCKED_FUNCTIONS: frozenset[str] = frozenset(
    {
        # Time-based denial of service.
        "pg_sleep",
        "pg_sleep_for",
        "pg_sleep_until",
        # Server file system access.
        "pg_read_file",
        "pg_read_binary_file",
        "pg_stat_file",
        "pg_ls_dir",
        "pg_file_write",
        "pg_file_rename",
        "pg_file_unlink",
        # Backend and server control.
        "pg_terminate_backend",
        "pg_cancel_backend",
        "pg_reload_conf",
        "pg_rotate_logfile",
        "pg_promote",
        "pg_switch_wal",
        "pg_backup_start",
        "pg_backup_stop",
        "pg_start_backup",
        "pg_stop_backup",
        "pg_log_backend_memory_contexts",
        "pg_import_system_collations",
        "pg_notify",
        # Session state and configuration.
        "set_config",
        "current_setting",
        # Sequence mutation and transaction id assignment.
        "nextval",
        "setval",
        "txid_current",
        "pg_current_xact_id",
        # Functions that run arbitrary SQL text or dump whole tables, bypassing the AST checks.
        "query_to_xml",
        "query_to_xml_and_xmlschema",
        "query_to_xmlschema",
        "table_to_xml",
        "table_to_xml_and_xmlschema",
        "table_to_xmlschema",
        "cursor_to_xml",
        "cursor_to_xmlschema",
        "schema_to_xml",
        "schema_to_xml_and_xmlschema",
        "schema_to_xmlschema",
        "database_to_xml",
        "database_to_xml_and_xmlschema",
        "database_to_xmlschema",
    }
)

BLOCKED_FUNCTION_PREFIXES: tuple[str, ...] = (
    "lo_",  # large objects: lo_import, lo_export, lo_unlink, ...
    "dblink",  # remote execution
    "pg_ls_",  # directory listings: pg_ls_logdir, pg_ls_waldir, ...
    "pg_read_",
    "pg_advisory_",
    "pg_try_advisory_",
    "pg_logical_",
    "pg_replication_",
    "pg_create_",
    "pg_drop_",
    "pg_stat_reset",
    "pg_stat_statements_reset",
)

SYSTEM_SCHEMAS: frozenset[str] = frozenset({"pg_catalog", "information_schema", "pg_toast"})


def _expression_types(*names: str) -> tuple[type[exp.Expression], ...]:
    """Resolve sqlglot expression classes by name, skipping any a given version lacks."""
    found: list[type[exp.Expression]] = []
    for name in names:
        cls = getattr(exp, name, None)
        if isinstance(cls, type) and issubclass(cls, exp.Expression):
            found.append(cls)
    return tuple(found)


FORBIDDEN_NODES: tuple[type[exp.Expression], ...] = _expression_types(
    "Insert",
    "Update",
    "Delete",
    "Merge",
    "Copy",
    "Create",
    "Drop",
    "Alter",
    "AlterTable",
    "TruncateTable",
    "Command",
    "Grant",
    "Revoke",
    "Set",
    "Transaction",
    "Commit",
    "Rollback",
    "Use",
    "Pragma",
    "LoadData",
    "Kill",
    "Cache",
    "Uncache",
    "Refresh",
    "Comment",
    "Describe",
    "Analyze",
)


class RejectionCode(StrEnum):
    EMPTY = "empty_query"
    TOO_LONG = "query_too_long"
    PARSE_ERROR = "parse_error"
    MULTI_STATEMENT = "multiple_statements"
    NOT_SELECT = "not_a_select"
    FORBIDDEN_NODE = "forbidden_statement"
    SELECT_INTO = "select_into"
    LOCKING = "locking_clause"
    FORBIDDEN_FUNCTION = "forbidden_function"
    BLOCKED_TABLE = "blocked_table"
    SYSTEM_CATALOG = "system_catalog"
    BLOCKED_COLUMN = "blocked_column"
    STAR_ON_SENSITIVE = "star_on_sensitive_table"
    WHOLE_ROW_ON_SENSITIVE = "whole_row_on_sensitive_table"


class GuardError(Exception):
    """Raised when a statement fails validation. ``reason`` is safe to show to the agent."""

    def __init__(self, code: RejectionCode, reason: str) -> None:
        super().__init__(reason)
        self.code = code
        self.reason = reason


@dataclass(frozen=True, slots=True)
class GuardResult:
    """A validated statement.

    ``sql`` is the normalized statement with the row cap the agent will see. ``execution_sql``
    is what actually runs: when the guard controls the limit it asks for one extra row so the
    caller can report ``truncated`` accurately, then discards that row.
    """

    sql: str
    execution_sql: str
    tables: tuple[str, ...]
    limit_applied: bool
    guard_controls_limit: bool


@dataclass(frozen=True, slots=True)
class GuardPolicy:
    max_rows: int = 100
    blocked_tables: frozenset[str] = frozenset()
    blocked_columns: frozenset[str] = frozenset()
    allow_system_catalogs: bool = False
    max_query_length: int = 20_000
    default_schema: str = "public"

    @classmethod
    def from_settings(cls, settings: Settings) -> GuardPolicy:
        return cls(
            max_rows=settings.max_rows,
            blocked_tables=frozenset(settings.blocked_tables),
            blocked_columns=frozenset(settings.blocked_columns),
            allow_system_catalogs=settings.allow_system_catalogs,
            max_query_length=settings.max_query_length,
            default_schema=settings.default_schema.lower(),
        )


@dataclass(slots=True)
class _ColumnRules:
    """Blocked-column configuration split into bare names and table-qualified names."""

    anywhere: set[str] = field(default_factory=set)
    by_table: dict[str, set[str]] = field(default_factory=dict)

    @classmethod
    def parse(cls, entries: Iterable[str]) -> _ColumnRules:
        rules = cls()
        for entry in entries:
            parts = [part.strip().strip('"').lower() for part in entry.split(".")]
            if len(parts) == 1:
                rules.anywhere.add(parts[0])
            else:
                rules.by_table.setdefault(".".join(parts[:-1]), set()).add(parts[-1])
        return rules


@dataclass(frozen=True, slots=True)
class _TableRef:
    schema: str | None
    name: str

    def keys(self, default_schema: str) -> tuple[str, str]:
        """Return ``(qualified, bare)`` lookup keys, assuming the default schema if unqualified."""
        return f"{self.schema or default_schema}.{self.name}", self.name

    def display(self) -> str:
        return f"{self.schema}.{self.name}" if self.schema else self.name


def function_name(node: exp.Func) -> str:
    """Return the lower-cased SQL name of a function call, typed or ``Anonymous``."""
    if isinstance(node, exp.Anonymous):
        name = node.this
        return (name.name if isinstance(name, exp.Expression) else str(name)).lower()
    return node.sql_name().lower()


def is_blocked_function(name: str) -> bool:
    bare = name.lower().rsplit(".", 1)[-1]
    return bare in BLOCKED_FUNCTIONS or bare.startswith(BLOCKED_FUNCTION_PREFIXES)


class SqlGuard:
    """Validates and rewrites agent-supplied SQL according to a :class:`GuardPolicy`."""

    def __init__(self, policy: GuardPolicy) -> None:
        self.policy = policy
        self._columns = _ColumnRules.parse(policy.blocked_columns)

    @property
    def blocked_column_names(self) -> frozenset[str]:
        """Every column name that is blocked somewhere, for catalog lookups and result scrubbing."""
        names = set(self._columns.anywhere)
        for columns in self._columns.by_table.values():
            names |= columns
        return frozenset(names)

    def validate(
        self,
        sql: str,
        *,
        sensitive_columns: Mapping[str, frozenset[str]] | None = None,
        apply_limit: bool = True,
    ) -> GuardResult:
        """Validate ``sql`` and return the rewritten statement, or raise :class:`GuardError`.

        ``sensitive_columns`` maps ``schema.table`` (lower case) to the blocked columns that
        table actually contains, as read from the live catalog. It lets ``SELECT *`` through on
        tables without sensitive columns while rejecting it on tables that have them.
        """
        tree = self._parse_single(sql)
        self._check_nodes(tree)
        self._check_functions(tree)
        tables = self._collect_tables(tree)
        self._check_tables(tables)
        sensitive = self._sensitive_tables(tables, sensitive_columns or {})
        aliases = self._alias_map(tree)
        self._check_columns(tree, tables, aliases, sensitive)
        self._check_stars(tree, aliases, sensitive)

        table_names = tuple(sorted({ref.display() for ref in tables}))
        if not apply_limit:
            rendered = tree.sql(dialect=DIALECT)
            return GuardResult(rendered, rendered, table_names, False, False)
        return self._apply_limit(tree, table_names)

    # Parsing and statement shape

    def _parse_single(self, sql: str) -> exp.Expression:
        text = sql.strip()
        if not text:
            raise GuardError(RejectionCode.EMPTY, "Query is empty.")
        if len(text) > self.policy.max_query_length:
            raise GuardError(
                RejectionCode.TOO_LONG,
                f"Query is {len(text)} characters; the limit is {self.policy.max_query_length}.",
            )
        try:
            statements = [s for s in sqlglot.parse(text, read=DIALECT) if s is not None]
        except SqlglotError as error:
            raise GuardError(
                RejectionCode.PARSE_ERROR,
                f"Query could not be parsed as PostgreSQL: {_first_line(str(error))}",
            ) from error
        if not statements:
            raise GuardError(RejectionCode.EMPTY, "Query contains no statement.")
        if len(statements) > 1:
            raise GuardError(
                RejectionCode.MULTI_STATEMENT,
                f"Exactly one statement is allowed; found {len(statements)}.",
            )
        tree = statements[0]
        if isinstance(tree, exp.Command):
            raise GuardError(
                RejectionCode.FORBIDDEN_NODE,
                f"Statement type {_command_name(tree)} is not allowed; only SELECT is permitted.",
            )
        if not isinstance(tree, (exp.Select, exp.SetOperation)):
            raise GuardError(
                RejectionCode.NOT_SELECT,
                f"Only SELECT queries are allowed; got {tree.key.upper()}.",
            )
        return tree

    def _check_nodes(self, tree: exp.Expression) -> None:
        for node in tree.walk():
            if isinstance(node, exp.Into):
                raise GuardError(RejectionCode.SELECT_INTO, "SELECT ... INTO is not allowed.")
            if isinstance(node, exp.Lock):
                raise GuardError(
                    RejectionCode.LOCKING,
                    "Row-locking clauses (FOR UPDATE / FOR SHARE) are not allowed.",
                )
            if isinstance(node, FORBIDDEN_NODES):
                label = _command_name(node) if isinstance(node, exp.Command) else node.key.upper()
                raise GuardError(
                    RejectionCode.FORBIDDEN_NODE,
                    f"{label} is not allowed anywhere in the query, including inside CTEs.",
                )

    def _check_functions(self, tree: exp.Expression) -> None:
        for node in tree.find_all(exp.Func):
            name = function_name(node)
            if is_blocked_function(name):
                raise GuardError(
                    RejectionCode.FORBIDDEN_FUNCTION, f"Function {name}() is not allowed."
                )

    # Tables

    @staticmethod
    def _collect_tables(tree: exp.Expression) -> list[_TableRef]:
        refs: list[_TableRef] = []
        for table in tree.find_all(exp.Table):
            if not isinstance(table.this, exp.Identifier):
                continue  # table-valued function such as generate_series(); checked as a Func
            schema = table.db.lower() if table.db else None
            refs.append(_TableRef(schema, table.name.lower()))
        return refs

    def _check_tables(self, tables: Iterable[_TableRef]) -> None:
        blocked = self.policy.blocked_tables
        for ref in tables:
            qualified, bare = ref.keys(self.policy.default_schema)
            if qualified in blocked or bare in blocked:
                raise GuardError(
                    RejectionCode.BLOCKED_TABLE, f"Table {ref.display()} is blocked by policy."
                )
            if self.policy.allow_system_catalogs:
                continue
            in_system_schema = ref.schema in SYSTEM_SCHEMAS
            if in_system_schema or (ref.schema is None and ref.name.startswith("pg_")):
                raise GuardError(
                    RejectionCode.SYSTEM_CATALOG,
                    f"System catalog {ref.display()} is not queryable here; use the "
                    "list_tables, describe_table and inspect_performance_issues tools instead.",
                )

    def _sensitive_tables(
        self,
        tables: Iterable[_TableRef],
        catalog: Mapping[str, frozenset[str]],
    ) -> dict[_TableRef, set[str]]:
        result: dict[_TableRef, set[str]] = {}
        for ref in tables:
            qualified, bare = ref.keys(self.policy.default_schema)
            columns = set(catalog.get(qualified, frozenset()))
            columns |= self._columns.by_table.get(qualified, set())
            columns |= self._columns.by_table.get(bare, set())
            if columns:
                result[ref] = columns
        return result

    @staticmethod
    def _alias_map(tree: exp.Expression) -> dict[str, _TableRef]:
        aliases: dict[str, _TableRef] = {}
        for table in tree.find_all(exp.Table):
            if not isinstance(table.this, exp.Identifier):
                continue
            ref = _TableRef(table.db.lower() if table.db else None, table.name.lower())
            aliases[table.alias_or_name.lower()] = ref
            aliases.setdefault(ref.name, ref)
        return aliases

    # Columns

    def _check_columns(
        self,
        tree: exp.Expression,
        tables: list[_TableRef],
        aliases: Mapping[str, _TableRef],
        sensitive: Mapping[_TableRef, set[str]],
    ) -> None:
        sensitive_aliases = {alias for alias, ref in aliases.items() if ref in sensitive}
        default_schema = self.policy.default_schema
        for column in tree.find_all(exp.Column):
            if isinstance(column.this, exp.Star):
                continue  # handled by _check_stars
            name = column.name.lower()
            qualifier = column.table.lower() if column.table else None

            if name in self._columns.anywhere:
                raise GuardError(RejectionCode.BLOCKED_COLUMN, f"Column {name} is blocked.")

            if qualifier is not None:
                candidates = [aliases[qualifier]] if qualifier in aliases else tables
            else:
                candidates = tables
            for ref in candidates:
                qualified, bare = ref.keys(default_schema)
                blocked_here = self._columns.by_table.get(
                    qualified, set()
                ) | self._columns.by_table.get(bare, set())
                if name in blocked_here:
                    raise GuardError(
                        RejectionCode.BLOCKED_COLUMN,
                        f"Column {ref.display()}.{name} is blocked.",
                    )

            # `SELECT c FROM customers c` or `to_jsonb(customers)` returns the whole row.
            if qualifier is None and name in sensitive_aliases:
                ref = aliases[name]
                raise GuardError(
                    RejectionCode.WHOLE_ROW_ON_SENSITIVE,
                    f"Whole-row reference to {ref.display()} is not allowed because it "
                    f"contains blocked columns ({_join(sensitive[ref])}).",
                )

    def _check_stars(
        self,
        tree: exp.Expression,
        aliases: Mapping[str, _TableRef],
        sensitive: Mapping[_TableRef, set[str]],
    ) -> None:
        if not sensitive:
            return
        for star in tree.find_all(exp.Star):
            parent = star.parent
            if isinstance(parent, exp.Count):
                continue  # count(*) expands nothing
            if isinstance(parent, exp.Column) and parent.table:
                ref = aliases.get(parent.table.lower())
                targets = [ref] if ref is not None else []
            else:
                targets = _direct_sources(star.find_ancestor(exp.Select), aliases)
            for ref in targets:
                if ref in sensitive:
                    raise GuardError(
                        RejectionCode.STAR_ON_SENSITIVE,
                        f"SELECT * on {ref.display()} would expose blocked columns "
                        f"({_join(sensitive[ref])}). List the columns you need explicitly.",
                    )

    # Row limit

    def _apply_limit(self, tree: exp.Expression, tables: tuple[str, ...]) -> GuardResult:
        cap = self.policy.max_rows
        limit = tree.args.get("limit")
        existing = _literal_int(limit.expression) if isinstance(limit, exp.Limit) else None

        if limit is not None and existing is not None and 0 <= existing <= cap:
            rendered = tree.sql(dialect=DIALECT)
            return GuardResult(rendered, rendered, tables, False, False)

        if limit is None or existing is not None:
            # Missing, or a plain integer above the cap: rewrite the literal in place.
            def build(n: int) -> str:
                copy = tree.copy()
                copy.set("limit", exp.Limit(expression=exp.Literal.number(n)))
                return copy.sql(dialect=DIALECT)
        else:
            # LIMIT ALL, LIMIT (subquery), FETCH FIRST, parameters: wrap instead of reasoning
            # about the expression.
            def build(n: int) -> str:
                inner = exp.Subquery(
                    this=tree.copy(),
                    alias=exp.TableAlias(this=exp.to_identifier("_pg_guard_limited")),
                )
                wrapped = exp.select("*").from_(inner).limit(n)
                return wrapped.sql(dialect=DIALECT)

        return GuardResult(build(cap), build(cap + 1), tables, True, True)


def _direct_sources(select: exp.Select | None, aliases: Mapping[str, _TableRef]) -> list[_TableRef]:
    """Tables a bare ``*`` in ``select`` expands over (FROM item and JOINed tables)."""
    if select is None:
        return []
    items: list[exp.Expression] = []
    from_clause = select.args.get("from") or select.args.get("from_")
    if isinstance(from_clause, exp.From):
        items.append(from_clause.this)
    for join in select.args.get("joins") or []:
        items.append(join.this)
    refs: list[_TableRef] = []
    for item in items:
        if isinstance(item, exp.Table) and isinstance(item.this, exp.Identifier):
            ref = aliases.get(item.alias_or_name.lower())
            if ref is not None:
                refs.append(ref)
    return refs


def _literal_int(node: exp.Expression | None) -> int | None:
    if isinstance(node, exp.Literal) and not node.is_string:
        try:
            return int(node.this)
        except ValueError:
            return None
    return None


def _command_name(node: exp.Expression) -> str:
    name = node.this
    return str(name).split()[0].upper() if name else "COMMAND"


def _first_line(text: str) -> str:
    return text.strip().splitlines()[0][:200] if text.strip() else "unknown error"


def _join(items: Iterable[str]) -> str:
    return ", ".join(sorted(items))
