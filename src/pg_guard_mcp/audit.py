"""Structured JSON audit logging.

Every record goes to ``stderr`` (or an injected stream in tests). ``stdout`` carries the stdio
JSON-RPC framing, so nothing in this package may ever write to it.

Queries are logged with string literals masked, so values an agent puts in a ``WHERE``
clause (emails, names, tokens) do not end up in log storage.
"""

from __future__ import annotations

import hashlib
import json
import logging
import sys
import time
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any, Literal, TextIO

import sqlglot
from sqlglot import exp
from sqlglot.errors import SqlglotError

AUDIT_LOGGER_NAME = "pg_guard_mcp.audit"
MAX_LOGGED_QUERY_CHARS = 2_000

GuardDecision = Literal["allowed", "rejected", "not_applicable"]
Outcome = Literal["ok", "rejected", "error"]


class JsonFormatter(logging.Formatter):
    """Render a record as one JSON object per line."""

    def format(self, record: logging.LogRecord) -> str:
        payload: dict[str, Any] = {
            "ts": datetime.fromtimestamp(record.created, tz=UTC).isoformat(timespec="milliseconds"),
            "level": record.levelname.lower(),
            "logger": record.name,
        }
        fields = getattr(record, "fields", None)
        if isinstance(fields, dict):
            payload.update(fields)
        else:
            payload["message"] = record.getMessage()
        if record.exc_info:
            payload["exception"] = self.formatException(record.exc_info)
        return json.dumps(payload, default=str, separators=(",", ":"))


def configure_logging(level: str = "INFO", stream: TextIO | None = None) -> None:
    """Send all log output (ours, the MCP SDK's, psycopg's) to stderr as JSON lines."""
    handler = logging.StreamHandler(stream or sys.stderr)
    handler.setFormatter(JsonFormatter())
    root = logging.getLogger()
    for existing in list(root.handlers):
        root.removeHandler(existing)
    root.addHandler(handler)
    root.setLevel(level)
    # Library chatter is rarely useful at INFO and would drown the audit trail.
    for noisy in ("mcp", "httpx", "uvicorn.access", "psycopg.pool", "sqlglot"):
        logging.getLogger(noisy).setLevel(max(logging.getLevelName(level), logging.WARNING))


def sanitize_sql(sql: str) -> str:
    """Return ``sql`` with string literals replaced by ``'?'``, truncated for logging.

    Unparseable input is not echoed at all; only its length and a short hash are kept, which
    is enough to correlate repeated attempts without storing the payload.
    """
    try:
        statements = [s for s in sqlglot.parse(sql, read="postgres") if s is not None]
        if not statements or any(isinstance(s, exp.Command) for s in statements):
            raise ValueError("opaque statement")

        def mask(node: exp.Expression) -> exp.Expression:
            if isinstance(node, exp.Literal) and node.is_string:
                return exp.Literal.string("?")
            return node

        text = "; ".join(s.transform(mask).sql(dialect="postgres") for s in statements)
    except (SqlglotError, ValueError, RecursionError):
        digest = hashlib.sha256(sql.encode("utf-8", "replace")).hexdigest()[:16]
        return f"<unparsed sql: {len(sql)} chars, sha256:{digest}>"
    if len(text) > MAX_LOGGED_QUERY_CHARS:
        return text[:MAX_LOGGED_QUERY_CHARS] + "...<truncated>"
    return text


@dataclass(slots=True)
class AuditEvent:
    """Mutable record filled in while a tool call runs, emitted once when it finishes."""

    tool: str
    action: str
    guard: GuardDecision = "not_applicable"
    outcome: Outcome = "ok"
    reason: str | None = None
    row_count: int | None = None
    extra: dict[str, Any] = field(default_factory=dict)

    def reject(self, reason: str) -> None:
        self.guard = "rejected"
        self.outcome = "rejected"
        self.reason = reason

    def fail(self, reason: str) -> None:
        self.outcome = "error"
        self.reason = reason


class AuditLogger:
    def __init__(self, stream: TextIO | None = None) -> None:
        self._logger = logging.getLogger(AUDIT_LOGGER_NAME)
        if stream is not None:
            # Dedicated handler, used by tests to capture records.
            self._logger = logging.getLogger(f"{AUDIT_LOGGER_NAME}.{id(self)}")
            self._logger.propagate = False
            self._logger.setLevel(logging.INFO)
            handler = logging.StreamHandler(stream)
            handler.setFormatter(JsonFormatter())
            self._logger.addHandler(handler)

    def emit(self, event: AuditEvent, duration_ms: float) -> None:
        fields: dict[str, Any] = {
            "event": "tool_call",
            "tool": event.tool,
            "action": event.action,
            "guard": event.guard,
            "outcome": event.outcome,
            "duration_ms": round(duration_ms, 2),
            "row_count": event.row_count,
        }
        if event.reason is not None:
            fields["reason"] = event.reason
        fields.update(event.extra)
        level = logging.WARNING if event.outcome != "ok" else logging.INFO
        self._logger.log(level, "tool_call", extra={"fields": fields})

    @contextmanager
    def record(self, tool: str, action: str) -> Iterator[AuditEvent]:
        """Time a tool call and emit exactly one audit record, even if it raises."""
        event = AuditEvent(tool=tool, action=action)
        started = time.perf_counter()
        try:
            yield event
        except BaseException as error:
            if event.outcome == "ok":
                event.fail(type(error).__name__)
            raise
        finally:
            self.emit(event, (time.perf_counter() - started) * 1000)
