"""Command-line entry point: ``pg-guard-mcp`` or ``python -m pg_guard_mcp``."""

from __future__ import annotations

import argparse
import asyncio
import contextlib
import logging
import sys
from collections.abc import Callable, Coroutine, Sequence
from pathlib import Path
from typing import Any

from pydantic import ValidationError

from pg_guard_mcp import __version__
from pg_guard_mcp.audit import configure_logging
from pg_guard_mcp.config import Settings
from pg_guard_mcp.server import create_server

logger = logging.getLogger("pg_guard_mcp")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="pg-guard-mcp",
        description="Read-only, AST-guarded PostgreSQL MCP server.",
    )
    parser.add_argument(
        "--transport",
        choices=["stdio", "streamable-http"],
        default="stdio",
        help="MCP transport (default: stdio).",
    )
    parser.add_argument("--host", default="127.0.0.1", help="HTTP bind address.")
    parser.add_argument("--port", type=int, default=8000, help="HTTP port.")
    parser.add_argument(
        "--env-file",
        type=Path,
        default=None,
        help="Load settings from this file instead of ./.env.",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    return parser


def run_async(main: Callable[[], Coroutine[Any, Any, None]]) -> None:
    """Run ``main`` on an event loop psycopg's async driver supports.

    psycopg 3 cannot use the ProactorEventLoop that Windows defaults to, so on Windows we
    select the SelectorEventLoop. Event loop policies are deprecated from Python 3.14, where
    ``asyncio.run(loop_factory=...)`` (available since 3.12) is the supported equivalent.
    """
    if sys.platform == "win32":
        if sys.version_info < (3, 14):
            asyncio.set_event_loop_policy(asyncio.WindowsSelectorEventLoopPolicy())
            asyncio.run(main())
        else:
            asyncio.run(main(), loop_factory=asyncio.SelectorEventLoop)
    else:
        asyncio.run(main())


def main(argv: Sequence[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        settings = Settings(_env_file=args.env_file) if args.env_file else Settings()
    except ValidationError as error:
        configure_logging("INFO")
        fields = ", ".join(".".join(str(p) for p in e["loc"]) for e in error.errors())
        logger.error("invalid configuration: %s (check DATABASE_URL and .env)", fields)
        return 2

    configure_logging(settings.log_level)
    server = create_server(settings)
    logger.info(
        "starting pg-guard-mcp %s (transport=%s, max_rows=%d, timeout_ms=%d)",
        __version__,
        args.transport,
        settings.max_rows,
        settings.statement_timeout_ms,
    )

    async def serve() -> None:
        if args.transport == "stdio":
            await server.run_stdio_async()
        else:
            await server.run_streamable_http_async(host=args.host, port=args.port)

    with contextlib.suppress(KeyboardInterrupt):
        run_async(serve)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
