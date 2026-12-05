"""CLI entrypoint for running the Hive Home MCP server and managing authentication."""

from __future__ import annotations

import argparse
import asyncio
import getpass
import json
import logging
import os
import sys
from collections.abc import Sequence

import uvicorn

from .auth import HiveAuthManager
from .exceptions import HiveError
from .server import create_server, create_streamable_http_app


def _configure_logging(level: str) -> None:
    # Always log to stderr so stdio MCP transport on stdout is never polluted.
    logging.basicConfig(
        level=getattr(logging, level.upper(), logging.INFO),
        format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
        stream=sys.stderr,
    )


async def _cmd_login(args: argparse.Namespace) -> int:
    auth = HiveAuthManager()
    username = args.username or input("Hive email: ").strip()
    password = args.password or getpass.getpass("Hive password: ")

    try:
        result = await auth.login(
            username=username,
            password=password,
            auto_register_device=not args.no_register_device,
            device_name=args.device_name,
        )
        if result.get("status") == "SMS_MFA_REQUIRED":
            dest = result.get("code_delivery_destination") or "your phone"
            print(f"SMS verification code sent to {dest}.", file=sys.stderr)
            code = input("Enter 6-digit SMS code: ").strip()
            result = await auth.submit_2fa(
                code=code,
                register_device=not args.no_register_device,
                device_name=args.device_name,
            )
    except HiveError as exc:
        print(f"Login failed: {exc}", file=sys.stderr)
        return 1

    print(json.dumps(result, indent=2))
    print(f"Session saved to {auth.store.path}", file=sys.stderr)
    return 0


async def _cmd_status(args: argparse.Namespace) -> int:
    auth = HiveAuthManager()
    summary = auth.state.to_safe_summary()
    summary["session_file"] = str(auth.store.path)
    if args.verify_device and auth.state.has_tokens:
        try:
            summary["cognito_device_remembered"] = await auth.is_device_registered()
        except HiveError as exc:
            summary["cognito_device_check_error"] = str(exc)
    print(json.dumps(summary, indent=2))
    return 0


async def _cmd_logout(args: argparse.Namespace) -> int:
    auth = HiveAuthManager()
    result = await auth.logout(forget_registered_device=args.forget_device)
    print(json.dumps(result, indent=2))
    return 0


def _add_server_args(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--transport",
        choices=("stdio", "streamable-http", "sse"),
        default=os.environ.get("MCP_HIVE_TRANSPORT", "stdio"),
        help="MCP transport (default: stdio, or MCP_HIVE_TRANSPORT).",
    )
    parser.add_argument(
        "--host",
        default=os.environ.get("MCP_HIVE_HOST", "127.0.0.1"),
        help="HTTP bind host (default: 127.0.0.1, or MCP_HIVE_HOST).",
    )
    parser.add_argument(
        "--port",
        type=int,
        default=int(os.environ.get("MCP_HIVE_PORT", "32677")),
        help="HTTP bind port (default: 32677, or MCP_HIVE_PORT).",
    )
    parser.add_argument(
        "--path",
        default=os.environ.get("MCP_HIVE_PATH", "/mcp"),
        help="Streamable HTTP mount path (default: /mcp, or MCP_HIVE_PATH).",
    )
    parser.add_argument(
        "--stateless",
        action="store_true",
        default=os.environ.get("MCP_HIVE_STATELESS", "").lower() in ("1", "true", "yes"),
        help="Run Streamable HTTP in stateless mode (no Mcp-Session-Id required).",
    )
    parser.add_argument(
        "--json-response",
        action="store_true",
        default=os.environ.get("MCP_HIVE_JSON_RESPONSE", "").lower() in ("1", "true", "yes"),
        help="Return application/json instead of SSE text/event-stream over Streamable HTTP.",
    )
    parser.add_argument(
        "--api-key",
        default=None,
        help="Require Authorization: Bearer <key> on HTTP endpoints (or set MCP_HIVE_API_KEY).",
    )
    parser.add_argument(
        "--allowed-hosts",
        default=None,
        help="Comma-separated allowed Host headers for DNS rebinding protection (e.g. 'mcp.example.com:*').",
    )
    parser.add_argument(
        "--allowed-origins",
        default=None,
        help="Comma-separated allowed Origin headers for DNS rebinding protection.",
    )
    parser.add_argument(
        "--log-level",
        default=os.environ.get("MCP_HIVE_LOG_LEVEL", "WARNING"),
        choices=("DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"),
        help="Logging level (written to stderr; default: WARNING).",
    )


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="mcp-hive",
        description="Hive Home Energy & IoT MCP Server and authentication CLI.",
    )
    _add_server_args(parser)

    sub = parser.add_subparsers(dest="command")

    serve_p = sub.add_parser("serve", help="Run the Hive MCP server.")
    _add_server_args(serve_p)

    login_p = sub.add_parser(
        "login",
        help="Interactively authenticate with Hive (Cognito SRP + SMS 2FA) and save session.",
    )
    login_p.add_argument("--username", "-u", help="Hive account email address.")
    login_p.add_argument("--password", "-p", help="Hive password (prompted securely if omitted).")
    login_p.add_argument("--device-name", help="Friendly name to register in Cognito.")
    login_p.add_argument(
        "--no-register-device",
        action="store_true",
        help="Skip registering this machine as a remembered Cognito device.",
    )

    status_p = sub.add_parser("status", help="Show saved Hive session status.")
    status_p.add_argument(
        "--verify-device",
        action="store_true",
        help="Query AWS Cognito to verify remembered-device status.",
    )

    logout_p = sub.add_parser("logout", help="Clear locally saved Hive session tokens.")
    logout_p.add_argument(
        "--forget-device",
        action="store_true",
        help="Also forget this device in AWS Cognito.",
    )

    return parser


def _parse_csv(raw: str | None) -> list[str] | None:
    if raw is None:
        return None
    items = [part.strip() for part in raw.split(",") if part.strip()]
    return items or None


def main(argv: Sequence[str] | None = None) -> None:
    parser = _build_parser()
    args = parser.parse_args(argv)
    _configure_logging(getattr(args, "log_level", "WARNING"))

    if args.command == "login":
        sys.exit(asyncio.run(_cmd_login(args)))
    if args.command == "status":
        sys.exit(asyncio.run(_cmd_status(args)))
    if args.command == "logout":
        sys.exit(asyncio.run(_cmd_logout(args)))

    if args.transport == "stdio":
        server = create_server(log_level=args.log_level)
        server.run(transport="stdio")
    elif args.transport == "streamable-http":
        app = create_streamable_http_app(
            host=args.host,
            streamable_http_path=args.path,
            stateless_http=args.stateless,
            json_response=args.json_response,
            api_key=args.api_key,
            allowed_hosts=_parse_csv(args.allowed_hosts),
            allowed_origins=_parse_csv(args.allowed_origins),
            log_level=args.log_level,
        )
        uvicorn.run(
            app,
            host=args.host,
            port=args.port,
            log_level=args.log_level.lower(),
        )
    else:
        server = create_server(log_level=args.log_level)
        server.run(transport="sse", host=args.host, port=args.port)


if __name__ == "__main__":
    main()
