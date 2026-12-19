"""Integration tests against the docker-compose demo database.

Run with:
    docker compose up -d --wait
    PG_GUARD_TEST_DATABASE_URL=postgresql://guard_ro:guard_ro@localhost:5433/shop \
        pytest -m integration
"""

from __future__ import annotations

import io
import os
from collections.abc import AsyncIterator
from typing import Any, cast

import pytest
from mcp import Client
from mcp.types import CallToolResult, TextContent, TextResourceContents

from pg_guard_mcp.audit import AuditLogger
from pg_guard_mcp.config import Settings
from pg_guard_mcp.db import DatabaseError, PostgresBackend, QueryTimeoutError
from pg_guard_mcp.server import create_server

DATABASE_URL = os.environ.get("PG_GUARD_TEST_DATABASE_URL")

pytestmark = [
    pytest.mark.integration,
    pytest.mark.skipif(not DATABASE_URL, reason="PG_GUARD_TEST_DATABASE_URL is not set"),
]


def make_settings(**overrides: Any) -> Settings:
    return Settings(
        database_url=DATABASE_URL,
        _env_file=None,
        **overrides,
    )


@pytest.fixture
async def backend() -> AsyncIterator[PostgresBackend]:
    instance = PostgresBackend(make_settings(statement_timeout_ms=500))
    await instance.open()
    try:
        yield instance
    finally:
        await instance.close()


def data(result: CallToolResult) -> dict[str, Any]:
    if result.is_error:
        block = result.content[0]
        raise AssertionError(block.text if isinstance(block, TextContent) else block)
    assert result.structured_content is not None
    return cast(dict[str, Any], result.structured_content)


# Database layer, independent of the AST guard


async def test_database_layer_blocks_writes_without_the_guard(backend: PostgresBackend) -> None:
    with pytest.raises(DatabaseError, match="read-only"):
        await backend.run_query("CREATE TABLE pwned (id int)", 10)


async def test_database_layer_enforces_statement_timeout(backend: PostgresBackend) -> None:
    with pytest.raises(QueryTimeoutError):
        await backend.run_query("SELECT pg_sleep(3)", 1)


async def test_transaction_is_read_only_and_rolled_back(backend: PostgresBackend) -> None:
    result = await backend.run_query(
        "SELECT current_setting('transaction_read_only'), current_setting('statement_timeout')",
        1,
    )
    assert result.rows == [["on", "500ms"]]


async def test_column_grants_hide_sensitive_columns_from_role(backend: PostgresBackend) -> None:
    with pytest.raises(DatabaseError, match="permission denied"):
        await backend.run_query("SELECT password_hash FROM customers", 1)


# Full MCP stack against PostgreSQL


async def test_end_to_end_tools() -> None:
    server = create_server(make_settings(), audit=AuditLogger(stream=io.StringIO()))
    async with Client(server) as client:
        tables = data(await client.call_tool("list_tables", {}))
        names = {t["name"]: t for t in tables["tables"]}
        assert {"customers", "orders", "order_items", "products", "audit_events"} <= set(names)
        assert names["orders"]["estimated_rows"] > 10_000

        described = data(await client.call_tool("describe_table", {"table_name": "customers"}))
        blocked = {c["name"] for c in described["columns"] if c["blocked"]}
        assert blocked == {"password_hash", "ssn", "api_key"}

        rows = data(await client.call_tool("run_readonly_query", {"sql": "SELECT * FROM orders"}))
        assert rows["row_count"] == 100
        assert rows["truncated"] is True

        star = await client.call_tool("run_readonly_query", {"sql": "SELECT * FROM customers"})
        assert star.is_error

        explained = data(
            await client.call_tool(
                "explain_query",
                {"sql": "SELECT id, total_cents FROM orders WHERE customer_id = 42"},
            )
        )
        assert [s["relation"] for s in explained["summary"]["seq_scans"]] == ["orders"]

        report = data(await client.call_tool("inspect_performance_issues", {}))
        found = {(i["kind"], i["index"] or i["table"]) for i in report["issues"]}
        assert ("missing_fk_index", "orders") in found
        assert ("duplicate_index", "idx_products_sku_dup") in found
        assert ("dead_tuple_bloat", "audit_events") in found

        overview = (await client.read_resource("postgres://schema/overview")).contents[0]
        assert isinstance(overview, TextResourceContents)
        assert "orders(customer_id) -> customers(id)" in overview.text

        health = (await client.read_resource("postgres://health/stats")).contents[0]
        assert isinstance(health, TextResourceContents)
        assert '"transaction_read_only": "on"' in health.text
