"""CLI entrypoint for running the Hive Home MCP server and managing authentication."""

from __future__ import annotations

import argparse
import asyncio
import getpass
import json
import logging
import sys
from collections.abc import Sequence

from .auth import HiveAuthManager
from .exceptions import HiveError
from .server import create_server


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


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="mcp-hive",
        description="Hive Home Energy & IoT MCP Server and authentication CLI.",
    )
    parser.add_argument(
        "--transport",
        choices=("stdio", "streamable-http", "sse"),
        default="stdio",
        help="MCP transport when running the server directly (default: stdio).",
    )
    parser.add_argument("--host", default="127.0.0.1", help="HTTP bind host (default: 127.0.0.1).")
    parser.add_argument("--port", type=int, default=8000, help="HTTP bind port (default: 8000).")
    parser.add_argument("--path", default="/mcp", help="Streamable HTTP path (default: /mcp).")
    parser.add_argument(
        "--log-level",
        default="WARNING",
        choices=("DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"),
        help="Logging level (written to stderr; default: WARNING).",
    )

    sub = parser.add_subparsers(dest="command")

    serve_p = sub.add_parser("serve", help="Run the Hive MCP server.")
    serve_p.add_argument(
        "--transport",
        choices=("stdio", "streamable-http", "sse"),
        default="stdio",
    )
    serve_p.add_argument("--host", default="127.0.0.1")
    serve_p.add_argument("--port", type=int, default=8000)
    serve_p.add_argument("--path", default="/mcp")
    serve_p.add_argument(
        "--log-level",
        default="WARNING",
        choices=("DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"),
    )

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

    # Default / "serve" command: start MCP server.
    server = create_server(log_level=args.log_level)
    if args.transport == "stdio":
        server.run(transport="stdio")
    elif args.transport == "streamable-http":
        server.run(
            transport="streamable-http",
            host=args.host,
            port=args.port,
            streamable_http_path=args.path,
        )
    else:
        server.run(transport="sse", host=args.host, port=args.port)


if __name__ == "__main__":
    main()
