"""End-to-end tests for the Streamable HTTP MCP transport (SSE streaming, stateless, Bearer auth)."""

from __future__ import annotations

import asyncio
import contextlib
import json
import socket

import httpx
import httpx2
import respx
import uvicorn
from mcp import ClientSession
from mcp.client.streamable_http import streamable_http_client

from mcp_hive.auth import HiveAuthManager
from mcp_hive.client import BEEKEEPER_BASE_URL, HiveClient
from mcp_hive.server import create_streamable_http_app
from mcp_hive.session_store import SessionStore


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


@contextlib.asynccontextmanager
async def _run_http_server(app):
    port = _free_port()
    config = uvicorn.Config(app, host="127.0.0.1", port=port, log_level="error")
    server = uvicorn.Server(config)
    task = asyncio.create_task(server.serve())
    base_url = f"http://127.0.0.1:{port}"
    try:
        async with httpx.AsyncClient() as probe:
            for _ in range(50):
                try:
                    resp = await probe.get(f"{base_url}/health", timeout=0.5)
                    if resp.status_code == 200:
                        break
                except httpx.HTTPError:
                    await asyncio.sleep(0.05)
            else:
                raise RuntimeError("Streamable HTTP test server failed to start")
        yield base_url
    finally:
        server.should_exit = True
        await task


def _make_auth_client(tmp_path) -> HiveClient:
    auth = HiveAuthManager(SessionStore(tmp_path / "session.json"))
    auth.set_tokens(
        id_token="stream-test-id-token",
        access_token="stream-test-access-token",
        refresh_token="stream-test-refresh-token",
        username="stream@example.com",
    )
    return HiveClient(auth=auth)


async def test_streamable_http_sse_and_mcp_client_flow(tmp_path):
    hive = _make_auth_client(tmp_path)
    app = create_streamable_http_app(client=hive, streamable_http_path="/mcp")

    with respx.mock(assert_all_mocked=False) as mock_router:
        mock_router.route(host="127.0.0.1").pass_through()
        mock_router.get(f"{BEEKEEPER_BASE_URL}/nodes/all").mock(
            return_value=httpx.Response(
                200,
                json={
                    "products": [
                        {
                            "id": "plug-1",
                            "type": "activeplug",
                            "state": {"name": "Office Plug", "status": "ON", "mode": "MANUAL"},
                            "props": {"online": True, "powerConsumption": 64.2},
                        }
                    ],
                    "devices": [],
                    "actions": [],
                },
            )
        )

        async with _run_http_server(app) as base_url:
            # 1. Verify /health endpoint
            async with httpx.AsyncClient() as http:
                health = await http.get(f"{base_url}/health")
                assert health.status_code == 200
                health_json = health.json()
                assert health_json["status"] == "ok"
                assert health_json["authenticated"] is True

                # 2. Verify raw Streamable HTTP SSE response + Mcp-Session-Id header
                init_resp = await http.post(
                    f"{base_url}/mcp",
                    headers={
                        "Accept": "application/json, text/event-stream",
                        "Content-Type": "application/json",
                    },
                    json={
                        "jsonrpc": "2.0",
                        "id": 1,
                        "method": "initialize",
                        "params": {
                            "protocolVersion": "2025-03-26",
                            "capabilities": {},
                            "clientInfo": {"name": "raw-http-test", "version": "1.0.0"},
                        },
                    },
                )
                assert init_resp.status_code == 200
                assert "text/event-stream" in init_resp.headers["content-type"]
                session_id = init_resp.headers.get("mcp-session-id")
                assert session_id
                assert "event: message" in init_resp.text
                assert '"mcp-hive"' in init_resp.text

                # Cleanly terminate raw session via HTTP DELETE
                del_resp = await http.delete(
                    f"{base_url}/mcp",
                    headers={"Mcp-Session-Id": session_id},
                )
                assert del_resp.status_code in (200, 204)

            # 3. Verify full official MCP Streamable HTTP client session
            async with (
                streamable_http_client(f"{base_url}/mcp") as (read, write),
                ClientSession(read, write) as session,
            ):
                init = await session.initialize()
                assert init.server_info.name == "mcp-hive"

                tools = await session.list_tools()
                assert len(tools.tools) == 37

                auth_call = await session.call_tool("hive_auth_status", {})
                auth_data = json.loads(auth_call.content[0].text)
                assert auth_data["authenticated"] is True
                assert auth_data["username"] == "stream@example.com"

                plugs_call = await session.call_tool("hive_get_plugs", {})
                plugs_data = json.loads(plugs_call.content[0].text)
                assert plugs_data["total_power_watts"] == 64.2
                assert plugs_data["plugs"][0]["name"] == "Office Plug"

                resources = await session.list_resources()
                assert len(resources.resources) == 5

                status_res = await session.read_resource("hive://status")
                assert "stream@example.com" in str(status_res)

                prompts = await session.list_prompts()
                assert len(prompts.prompts) == 2


async def test_streamable_http_stateless_mode(tmp_path):
    hive = _make_auth_client(tmp_path)
    app = create_streamable_http_app(
        client=hive,
        streamable_http_path="/mcp",
        stateless_http=True,
        json_response=True,
    )

    async with _run_http_server(app) as base_url, httpx.AsyncClient() as http:
        resp = await http.post(
            f"{base_url}/mcp",
            headers={
                "Accept": "application/json, text/event-stream",
                "Content-Type": "application/json",
            },
            json={
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {
                    "protocolVersion": "2025-03-26",
                    "capabilities": {},
                    "clientInfo": {"name": "stateless-test", "version": "1.0.0"},
                },
            },
        )
        assert resp.status_code == 200
        assert "application/json" in resp.headers["content-type"]
        assert resp.json()["result"]["serverInfo"]["name"] == "mcp-hive"


async def test_streamable_http_bearer_auth_middleware(tmp_path):
    hive = _make_auth_client(tmp_path)
    secret = "test-mcp-bearer-secret"
    app = create_streamable_http_app(
        client=hive,
        streamable_http_path="/mcp",
        api_key=secret,
    )

    async with _run_http_server(app) as base_url:
        async with httpx.AsyncClient() as http:
            # /health stays exempt
            health = await http.get(f"{base_url}/health")
            assert health.status_code == 200

            # Missing token -> 401
            no_auth = await http.post(
                f"{base_url}/mcp",
                headers={"Accept": "application/json, text/event-stream"},
                json={"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}},
            )
            assert no_auth.status_code == 401
            assert no_auth.headers.get("www-authenticate") == "Bearer"

            # Wrong token -> 401
            bad_auth = await http.post(
                f"{base_url}/mcp",
                headers={
                    "Authorization": "Bearer wrong-token",
                    "Accept": "application/json, text/event-stream",
                },
                json={"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}},
            )
            assert bad_auth.status_code == 401

        # Valid Bearer token works through official MCP Streamable HTTP client
        async with (
            httpx2.AsyncClient(headers={"Authorization": f"Bearer {secret}"}) as authed_http,
            streamable_http_client(f"{base_url}/mcp", http_client=authed_http) as (read, write),
            ClientSession(read, write) as session,
        ):
            init = await session.initialize()
            assert init.server_info.name == "mcp-hive"
            res = await session.call_tool("hive_auth_status", {})
            assert "stream@example.com" in res.content[0].text
