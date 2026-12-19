"""In-memory DatabaseBackend used by the protocol tests. No PostgreSQL required."""

from __future__ import annotations

from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from typing import Any

from pg_guard_mcp.db import DatabaseError, RawResult, Row, TableDetails

CUSTOMER_COLUMNS: list[Row] = [
    {"name": "id", "data_type": "bigint", "nullable": False, "default": None, "comment": None},
    {"name": "email", "data_type": "text", "nullable": False, "default": None, "comment": None},
    {
        "name": "password_hash",
        "data_type": "text",
        "nullable": False,
        "default": "'x'::text",
        "comment": None,
    },
    {"name": "ssn", "data_type": "text", "nullable": True, "default": None, "comment": None},
]

ORDER_COLUMNS: list[Row] = [
    {"name": "id", "data_type": "bigint", "nullable": False, "default": None, "comment": None},
    {
        "name": "customer_id",
        "data_type": "bigint",
        "nullable": False,
        "default": None,
        "comment": None,
    },
    {
        "name": "total_cents",
        "data_type": "bigint",
        "nullable": False,
        "default": None,
        "comment": None,
    },
]

SAMPLE_PLAN: list[dict[str, Any]] = [
    {
        "Plan": {
            "Node Type": "Aggregate",
            "Startup Cost": 520.0,
            "Total Cost": 520.01,
            "Plan Rows": 1,
            "Plans": [
                {
                    "Node Type": "Seq Scan",
                    "Relation Name": "orders",
                    "Alias": "orders",
                    "Startup Cost": 0.0,
                    "Total Cost": 520.0,
                    "Plan Rows": 5,
                    "Filter": "(customer_id = 42)",
                }
            ],
        },
        "Planning Time": 0.1,
    }
]


@dataclass
class FakeBackend:
    """Returns canned catalog rows and records every statement it is asked to run."""

    query_handler: Callable[[str, int], RawResult] | None = None
    executed: list[str] = field(default_factory=list)
    explained: list[tuple[str, bool]] = field(default_factory=list)
    opened: int = 0
    closed: int = 0
    fail_with: DatabaseError | None = None

    async def open(self) -> None:
        self.opened += 1

    async def close(self) -> None:
        self.closed += 1

    def _maybe_fail(self) -> None:
        if self.fail_with is not None:
            raise self.fail_with

    async def run_query(self, query: str, max_rows: int) -> RawResult:
        self._maybe_fail()
        self.executed.append(query)
        if self.query_handler is not None:
            return self.query_handler(query, max_rows)
        return RawResult(columns=["id", "total_cents"], rows=[[1, 1500], [2, 2500]])

    async def explain(self, query: str, *, analyze: bool) -> list[dict[str, Any]]:
        self._maybe_fail()
        self.explained.append((query, analyze))
        return SAMPLE_PLAN

    async def list_tables(self, schema: str) -> list[Row]:
        self._maybe_fail()
        if schema != "public":
            return []
        return [
            {
                "name": "customers",
                "kind": "table",
                "estimated_rows": 5000,
                "total_bytes": 1_000_000,
                "total_size": "977 kB",
                "comment": None,
            },
            {
                "name": "orders",
                "kind": "table",
                "estimated_rows": 25000,
                "total_bytes": 4_000_000,
                "total_size": "3906 kB",
                "comment": None,
            },
            {
                "name": "secrets",
                "kind": "table",
                "estimated_rows": 3,
                "total_bytes": 8192,
                "total_size": "8192 bytes",
                "comment": None,
            },
        ]

    async def table_details(self, schema: str, table: str) -> TableDetails | None:
        self._maybe_fail()
        if schema != "public" or table not in {"customers", "orders"}:
            return None
        header = {"oid": 1, "name": table, "kind": "table", "estimated_rows": 10}
        columns = CUSTOMER_COLUMNS if table == "customers" else ORDER_COLUMNS
        fks = (
            [
                {
                    "name": "orders_customer_id_fkey",
                    "definition": "FOREIGN KEY (customer_id) REFERENCES customers(id)",
                    "referenced_table": "customers",
                    "columns": ["customer_id"],
                    "referenced_columns": ["id"],
                }
            ]
            if table == "orders"
            else []
        )
        indexes = [
            {
                "name": f"{table}_pkey",
                "definition": f"CREATE UNIQUE INDEX {table}_pkey ON {table} USING btree (id)",
                "is_unique": True,
                "is_primary": True,
                "size_bytes": 16384,
                "scans": 12,
            }
        ]
        return TableDetails(header, columns, ["id"], fks, indexes)

    async def schema_columns(self, schema: str) -> list[Row]:
        self._maybe_fail()
        rows: list[Row] = []
        for table, cols in (("customers", CUSTOMER_COLUMNS), ("orders", ORDER_COLUMNS)):
            for col in cols:
                rows.append(
                    {
                        "table_name": table,
                        "kind": "table",
                        "name": col["name"],
                        "data_type": col["data_type"],
                        "nullable": col["nullable"],
                        "is_primary_key": col["name"] == "id",
                    }
                )
        return rows

    async def schema_foreign_keys(self, schema: str) -> list[Row]:
        self._maybe_fail()
        return [
            {
                "table_name": "orders",
                "name": "orders_customer_id_fkey",
                "definition": "FOREIGN KEY (customer_id) REFERENCES customers(id)",
                "referenced_table": "customers",
                "columns": ["customer_id"],
                "referenced_columns": ["id"],
            }
        ]

    async def sensitive_columns(self, names: Sequence[str]) -> list[Row]:
        self._maybe_fail()
        wanted = {n.lower() for n in names}
        return [
            {"schema_name": "public", "table_name": "customers", "column_name": col["name"]}
            for col in CUSTOMER_COLUMNS
            if col["name"] in wanted
        ]

    async def table_stats(self, schema: str) -> list[Row]:
        self._maybe_fail()
        return [
            {
                "table_name": "orders",
                "seq_scan": 60,
                "seq_tup_read": 1_500_000,
                "idx_scan": 2,
                "n_live_tup": 25_000,
                "n_dead_tup": 0,
                "last_vacuum": None,
                "last_autovacuum": None,
            },
            {
                "table_name": "audit_events",
                "seq_scan": 1,
                "seq_tup_read": 0,
                "idx_scan": 50,
                "n_live_tup": 18_000,
                "n_dead_tup": 12_000,
                "last_vacuum": None,
                "last_autovacuum": None,
            },
        ]

    async def index_stats(self, schema: str) -> list[Row]:
        self._maybe_fail()
        return []

    async def missing_fk_indexes(self, schema: str) -> list[Row]:
        self._maybe_fail()
        return [
            {
                "table_name": "orders",
                "constraint_name": "orders_customer_id_fkey",
                "referenced_table": "customers",
                "estimated_rows": 25_000,
                "columns": ["customer_id"],
            }
        ]

    async def health(self) -> Row:
        self._maybe_fail()
        return {"database": "shop", "server_version": "16.4", "cache_hit_ratio": 0.99}

    async def top_tables(self, limit: int) -> list[Row]:
        self._maybe_fail()
        return [{"schema_name": "public", "name": "orders", "total_bytes": 4_000_000}]
