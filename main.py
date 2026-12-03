"""Unified CLI entrypoint for ZENITH 2K26 BFSI-01 seeding, API serving, and audit verification."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from api.app import main as serve_api_main
from core.audit import AuditLogger
from core.config import load_settings
from db.seed import main as seed_main


def _build_parser() -> argparse.ArgumentParser:
    """Build top-level CLI parser for seed, serve-api, and verify-audit subcommands."""
    parser = argparse.ArgumentParser(
        prog="zenith-bfsi01",
        description="ZENITH 2K26 BFSI-01 SQL data masking proxy CLI.",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    subparsers.add_parser(
        "seed",
        help="Seed SQLite, PostgreSQL, and/or MySQL BFSI databases (forwards args to db.seed).",
        add_help=False,
    )

    serve_parser = subparsers.add_parser(
        "serve-api",
        help="Start the FastAPI SQL masking proxy server.",
    )
    serve_parser.add_argument(
        "--host",
        default="127.0.0.1",
        help="Bind host (default: 127.0.0.1).",
    )
    serve_parser.add_argument(
        "--port",
        type=int,
        default=8000,
        help="Bind port (default: 8000).",
    )

    verify_parser = subparsers.add_parser(
        "verify-audit",
        help="Verify hash-chain integrity of the isolated audit.db log.",
    )
    verify_parser.add_argument(
        "--audit-db",
        type=Path,
        default=None,
        help="Optional path to audit SQLite database (defaults to ProxySettings.audit_db_path).",
    )
    return parser


def main(argv: list[str] | None = None) -> None:
    """Dispatch CLI subcommands for database seeding, API hosting, and audit verification."""
    raw_argv = list(sys.argv[1:] if argv is None else argv)
    if raw_argv and raw_argv[0] == "seed":
        seed_main(raw_argv[1:])
        return

    parser = _build_parser()
    args = parser.parse_args(raw_argv)

    if args.command == "serve-api":
        serve_api_main(["--host", str(args.host), "--port", str(args.port)])
        return

    if args.command == "verify-audit":
        settings = load_settings()
        audit_path = args.audit_db if args.audit_db is not None else settings.audit_db_path
        logger = AuditLogger(audit_path)
        result = logger.verify_audit_chain()
        print(result.model_dump_json(indent=2))
        if not result.valid:
            raise SystemExit(1)


if __name__ == "__main__":
    main()
