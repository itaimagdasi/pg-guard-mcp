from __future__ import annotations

import io
import json

import pytest

from pg_guard_mcp.audit import AuditLogger, sanitize_sql


def test_sanitize_masks_string_literals() -> None:
    out = sanitize_sql("SELECT id FROM customers WHERE email = 'alice@example.com' AND id = 7")
    assert "alice@example.com" not in out
    assert "'?'" in out
    assert "7" in out


def test_sanitize_does_not_echo_unparseable_input() -> None:
    out = sanitize_sql("DO $$ secret payload $$")
    assert "secret" not in out
    assert out.startswith("<unparsed sql:")


def test_record_emits_one_json_line_with_outcome() -> None:
    stream = io.StringIO()
    audit = AuditLogger(stream=stream)
    with audit.record("run_readonly_query", "SELECT 1") as event:
        event.guard = "allowed"
        event.row_count = 1
    with pytest.raises(RuntimeError), audit.record("run_readonly_query", "SELECT 2"):
        raise RuntimeError("boom")

    first, second = (json.loads(line) for line in stream.getvalue().splitlines())
    assert first["tool"] == "run_readonly_query"
    assert first["guard"] == "allowed"
    assert first["outcome"] == "ok"
    assert first["row_count"] == 1
    assert isinstance(first["duration_ms"], float)
    assert second["outcome"] == "error"
    assert second["reason"] == "RuntimeError"
