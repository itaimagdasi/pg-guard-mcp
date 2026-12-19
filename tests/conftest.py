from __future__ import annotations

import asyncio
import sys
from collections.abc import Mapping

import pytest

from pg_guard_mcp.config import Settings
from pg_guard_mcp.guard import GuardPolicy, SqlGuard

if sys.platform == "win32":
    from pytest_asyncio.plugin import LoopFactory

    def pytest_asyncio_loop_factories(
        config: pytest.Config, item: pytest.Item
    ) -> Mapping[str, LoopFactory]:
        """psycopg's async driver needs a selector loop on Windows (Proactor is the default)."""
        return {"selector": asyncio.SelectorEventLoop}


SENSITIVE = {"public.customers": frozenset({"password_hash", "ssn", "api_key"})}


@pytest.fixture
def policy() -> GuardPolicy:
    return GuardPolicy(
        max_rows=100,
        blocked_tables=frozenset({"secrets", "billing.invoices"}),
        blocked_columns=frozenset({"password_hash", "ssn", "api_key", "tickets.internal_note"}),
    )


@pytest.fixture
def guard(policy: GuardPolicy) -> SqlGuard:
    return SqlGuard(policy)


@pytest.fixture
def settings() -> Settings:
    return Settings(
        database_url="postgresql://fake:fake@localhost:1/fake",
        blocked_tables=["secrets"],
        blocked_columns=["password_hash", "ssn", "api_key"],
        max_rows=100,
        _env_file=None,
    )
