# MCP Hive (`mcp-hive`)

An unofficial **Model Context Protocol (MCP)** server wrapping the reverse-engineered **Hive Home** (Centrica / British Gas) Energy & IoT APIs, including full **AWS Cognito SRP-6a authentication**, **SMS 2FA**, **remembered-device registration**, and automatic token refresh.

> **Disclaimer:** Hive Home does not publish an official public developer API. This server implements the community reverse-engineered Beekeeper (`beekeeper-uk.hivehome.com/1.0`), Weather (`weather.prod.bgchprod.info`), and AWS Cognito SSO (`sso.hivehome.com`) endpoints popularized by `Pyhass/Pyhive`. Use responsibly and at your own risk.

---

## Features

- **Full AWS Cognito SRP-6a Authentication (`src/mcp_hive/srp.py`, `src/mcp_hive/auth.py`)**
  - Dynamic SSO bootstrap from `https://sso.hivehome.com/` (discovers live Cognito User Pool ID, Public Client ID, and AWS region automatically).
  - Handles `USER_SRP_AUTH` → `PASSWORD_VERIFIER`, interactive `SMS_MFA` 2FA challenges, and `DEVICE_SRP_AUTH` → `DEVICE_PASSWORD_VERIFIER`.
  - Automatic **Cognito Trusted / Remembered Device** registration (`confirm_device` + `update_device_status`) so you don't get prompted for SMS 2FA repeatedly.
  - Concurrency-safe proactive token refresh at 90% of token lifetime plus automatic single retry on HTTP 401/403.
  - Persistent local session storage (`~/.config/mcp-hive/session.json` with atomic `0600` file permissions). Plaintext user passwords are **never** written to disk.
- **Complete Hive Home API Coverage (`src/mcp_hive/client.py`, `src/mcp_hive/server.py`)**
  - **37 MCP Tools** across auth, overview/discovery, heating thermostats, TRVs, hot water, 7-day weekly schedules (with read-back verification), temperature history, holiday mode, smart plugs with live Wattage monitoring, warm/tuneable/RGB lights, motion & contact sensors, Hive Hubs & Hive Sense detectors, sensor event history, Hive Actions automations, local weather, and an authenticated raw Beekeeper escape hatch.
  - **Friendly name or UUID resolution**: pass `"Living Room"`, `"Hot Water"`, or `"Desk Plug"` instead of Hive UUIDs.
  - **5 MCP Resources** (`hive://status`, `hive://overview`, `hive://products`, `hive://devices`, `hive://actions`) and **2 MCP Prompts** (`hive_energy_audit`, `hive_leaving_home`).
  - **Dual MCP Transports**: `stdio` (default for local MCP hosts) and `streamable-http` (`/mcp`).

---

## Installation

Requires Python 3.11+.

```bash
python3 -m venv .venv
.venv/bin/pip install -e ".[dev]"
```

---

## Authentication

### Option 1: Terminal Login (Recommended)

Run the interactive CLI once in your terminal so your Hive password never appears in chat or config files:

```bash
.venv/bin/mcp-hive login
```

This completes Cognito SRP login, prompts for your 6-digit SMS 2FA code if enabled, registers your machine as a remembered device, and saves tokens to `~/.config/mcp-hive/session.json` (`0600`).

Check or clear your session anytime:

```bash
.venv/bin/mcp-hive status --verify-device
.venv/bin/mcp-hive logout --forget-device
```

### Option 2: MCP Auth Tools

From any MCP client, call:
1. `hive_login` (using `username`/`password` or `HIVE_USERNAME`/`HIVE_PASSWORD` env vars)
2. If Hive returns `SMS_MFA_REQUIRED`, call `hive_submit_2fa` with the 6-digit SMS code.

### Option 3: Environment Variables

| Variable | Description |
| --- | --- |
| `HIVE_USERNAME` / `HIVE_PASSWORD` | Optional credentials for headless auto-login or fallback re-login |
| `HIVE_ID_TOKEN` / `HIVE_ACCESS_TOKEN` / `HIVE_REFRESH_TOKEN` | Optional pre-existing Cognito tokens |
| `HIVE_SESSION_FILE` | Custom path for `session.json` (default: `~/.config/mcp-hive/session.json`) |
| `HIVE_DEVICE_NAME` | Friendly device name registered in Cognito (default: `mcp-hive-<hostname>`) |
| `HIVE_API_BASE_URL` | Override Beekeeper base URL (default: `https://beekeeper-uk.hivehome.com/1.0`) |

---

## Connecting to Antigravity (or Any MCP Client)

### Local `stdio` (`~/.gemini/config/mcp_config.json`)

```json
{
  "mcpServers": {
    "hive": {
      "command": "/Users/chrisjelliman/AntiGravity/MCP Hive/.venv/bin/mcp-hive",
      "args": ["serve", "--transport", "stdio"]
    }
  }
}
```

### Remote / Local Streamable HTTP

Start the Streamable HTTP server (SSE streaming enabled by default on `/mcp`, plus `GET /health`):

```bash
.venv/bin/mcp-hive serve --transport streamable-http --host 127.0.0.1 --port 32677
```

For network/cloud deployments, you can protect `/mcp` with a Bearer token, enable stateless mode, or run directly via `uvicorn`:

```bash
# With Bearer auth + stateless mode
.venv/bin/mcp-hive serve --transport streamable-http \
  --host 0.0.0.0 --port 32677 \
  --api-key "your-secret-token" \
  --allowed-hosts "mcp.example.com:*" \
  --stateless

# Or directly with uvicorn ASGI factory (uses MCP_HIVE_* env vars)
MCP_HIVE_API_KEY="your-secret-token" \
  .venv/bin/uvicorn mcp_hive.server:create_streamable_http_app --factory --host 127.0.0.1 --port 32677
```

Supported Streamable HTTP environment variables: `MCP_HIVE_TRANSPORT`, `MCP_HIVE_HOST`, `MCP_HIVE_PORT`, `MCP_HIVE_PATH` (default `/mcp`), `MCP_HIVE_STATELESS`, `MCP_HIVE_JSON_RESPONSE`, `MCP_HIVE_API_KEY`, `MCP_HIVE_ALLOWED_HOSTS`, `MCP_HIVE_ALLOWED_ORIGINS`, `MCP_HIVE_LOG_LEVEL`.

Configure in Antigravity (`~/.gemini/config/mcp_config.json`):

```json
{
  "mcpServers": {
    "hive": {
      "serverUrl": "http://127.0.0.1:32677/mcp",
      "headers": {
        "Authorization": "Bearer your-secret-token"
      }
    }
  }
}
```
*(Omit `headers` if you did not set `--api-key` / `MCP_HIVE_API_KEY`.)*

---

## Docker & Docker Compose

A production `Dockerfile`, `docker-compose.yml`, `.dockerignore`, and `.env.example` are included for running the Streamable HTTP server on port **`32677`** with persistent session storage (`/data/session.json`).

```bash
# 1. Optional: copy and customize environment variables (e.g., MCP_HIVE_API_KEY)
cp .env.example .env

# 2. Build the image
docker compose build

# 3. Authenticate interactively once (saves Cognito tokens + remembered device to the persistent volume)
docker compose run --rm -it mcp-hive login

# 4. Start the Streamable HTTP MCP server in the background
docker compose up -d

# 5. Verify health and session status
curl http://127.0.0.1:32677/health
docker compose run --rm mcp-hive status --verify-device
```

---

## MCP Tools Reference

| Category | Tools |
| --- | --- |
| **Auth & Session** | `hive_auth_status`, `hive_login`, `hive_submit_2fa`, `hive_refresh_token`, `hive_set_tokens`, `hive_register_device`, `hive_forget_device`, `hive_logout` |
| **Overview & Discovery** | `hive_get_overview`, `hive_list_products`, `hive_list_devices`, `hive_get_product`, `hive_set_node_state`, `hive_raw_api_request` |
| **Heating & TRVs** | `hive_get_heating_status`, `hive_set_heating_temperature`, `hive_set_heating_mode`, `hive_boost_heating`, `hive_set_heat_on_demand`, `hive_get_temperature_history`, `hive_get_schedule`, `hive_set_schedule` |
| **Hot Water** | `hive_get_hotwater_status`, `hive_set_hotwater_mode`, `hive_boost_hotwater` |
| **Holiday Mode** | `hive_get_holiday_mode`, `hive_set_holiday_mode`, `hive_cancel_holiday_mode` |
| **Smart Plugs & Power** | `hive_get_plugs`, `hive_set_plug_state` |
| **Smart Lights** | `hive_get_lights`, `hive_set_light_state` |
| **Sensors, Hubs & Events** | `hive_get_sensors_and_hubs`, `hive_get_sensor_events` |
| **Actions (Automations)** | `hive_list_actions`, `hive_set_action_enabled` |
| **Weather** | `hive_get_weather` |

---

## Development & Testing

```bash
.venv/bin/pytest -v
.venv/bin/ruff check src tests
```
