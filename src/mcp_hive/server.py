"""MCP server exposing all reverse-engineered Hive Home Energy & IoT APIs."""

from __future__ import annotations

import hmac
import json
import logging
import os
from contextlib import asynccontextmanager
from datetime import UTC, datetime, timedelta
from typing import Any

from mcp.server.mcpserver import MCPServer
from mcp.server.transport_security import TransportSecuritySettings
from mcp.types import ToolAnnotations
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import JSONResponse
from starlette.types import ASGIApp, Receive, Scope, Send

from . import __version__
from .client import HiveClient
from .exceptions import HiveError

_LOGGER = logging.getLogger(__name__)

_READ_ONLY = ToolAnnotations(
    readOnlyHint=True,
    destructiveHint=False,
    idempotentHint=True,
    openWorldHint=True,
)
_MUTATE = ToolAnnotations(
    readOnlyHint=False,
    destructiveHint=False,
    idempotentHint=True,
    openWorldHint=True,
)
_DESTRUCTIVE = ToolAnnotations(
    readOnlyHint=False,
    destructiveHint=True,
    idempotentHint=False,
    openWorldHint=True,
)

SERVER_INSTRUCTIONS = (
    "Hive Home Energy & IoT MCP Server. "
    "Before querying or controlling Hive devices, check authentication with hive_auth_status. "
    "If not authenticated, call hive_login (or ask the user to run `mcp-hive login` in a terminal "
    "so credentials stay out of chat). If Hive responds with SMS_MFA_REQUIRED, ask the user for "
    "their 6-digit SMS code and call hive_submit_2fa. Devices and zones can be referenced by either "
    "exact Hive UUID or friendly name (e.g. 'Living Room', 'Hot Water')."
)


def _format_error(exc: Exception) -> dict[str, Any]:
    return {
        "error": type(exc).__name__,
        "message": str(exc),
    }


def create_server(
    client: HiveClient | None = None,
    *,
    log_level: str = "INFO",
) -> MCPServer:
    """Create and configure the Hive Home MCPServer instance."""
    hive = client or HiveClient()

    @asynccontextmanager
    async def _lifespan(_server: MCPServer):
        try:
            yield
        finally:
            await hive.aclose()

    mcp = MCPServer(
        name="mcp-hive",
        title="Hive Home Energy & IoT",
        description=(
            "MCP server wrapping the reverse-engineered Hive Home Beekeeper, Weather, "
            "and AWS Cognito SRP authentication APIs."
        ),
        instructions=SERVER_INSTRUCTIONS,
        version=__version__,
        log_level=log_level.upper(),  # type: ignore[arg-type]
        lifespan=_lifespan,
    )

    # ==================================================================
    # 1. Authentication & Session Management Tools
    # ==================================================================

    @mcp.tool(annotations=_READ_ONLY)
    async def hive_auth_status(verify_device_with_cognito: bool = False) -> dict[str, Any]:
        """Check current Hive authentication status, token expiry, and remembered-device state.

        Args:
            verify_device_with_cognito: When True and authenticated, also queries AWS Cognito
                to confirm the local device is still marked as remembered.
        """
        summary = hive.auth.state.to_safe_summary()
        summary["pending_sms_2fa"] = hive.auth.has_pending_mfa
        summary["session_file"] = str(hive.auth.store.path)
        if verify_device_with_cognito and hive.auth.state.has_tokens:
            try:
                summary["cognito_device_remembered"] = await hive.auth.is_device_registered()
            except HiveError as exc:
                summary["cognito_device_check_error"] = str(exc)
        return summary

    @mcp.tool(annotations=_MUTATE)
    async def hive_login(
        username: str | None = None,
        password: str | None = None,
        auto_register_device: bool = True,
        device_name: str | None = None,
    ) -> dict[str, Any]:
        """Log in to Hive Home using AWS Cognito SRP-6a.

        Falls back to HIVE_USERNAME and HIVE_PASSWORD environment variables when omitted.
        Returns status='AUTHENTICATED' or status='SMS_MFA_REQUIRED' (follow up with hive_submit_2fa).

        Args:
            username: Hive account email address (optional if HIVE_USERNAME is set).
            password: Hive account password (optional if HIVE_PASSWORD is set).
            auto_register_device: Register & remember this device if Cognito returns NewDeviceMetadata.
            device_name: Optional friendly name for the remembered device in Cognito.
        """
        try:
            return await hive.auth.login(
                username=username,
                password=password,
                auto_register_device=auto_register_device,
                device_name=device_name,
            )
        except HiveError as exc:
            return _format_error(exc)

    @mcp.tool(annotations=_MUTATE)
    async def hive_submit_2fa(
        code: str,
        register_device: bool = True,
        device_name: str | None = None,
    ) -> dict[str, Any]:
        """Submit the 6-digit SMS 2FA verification code after hive_login returns SMS_MFA_REQUIRED.

        Args:
            code: The SMS verification code sent by Hive.
            register_device: Automatically confirm and remember this device to avoid repeated 2FA prompts.
            device_name: Optional friendly device name for Cognito.
        """
        try:
            return await hive.auth.submit_2fa(
                code=code,
                register_device=register_device,
                device_name=device_name,
            )
        except HiveError as exc:
            return _format_error(exc)

    @mcp.tool(annotations=_MUTATE)
    async def hive_refresh_token(force: bool = True) -> dict[str, Any]:
        """Refresh the current AWS Cognito session tokens using the stored refresh token.

        Args:
            force: Force refresh even if the token has not yet reached 90% of its lifetime.
        """
        try:
            return await hive.auth.refresh_tokens(force=force)
        except HiveError as exc:
            return _format_error(exc)

    @mcp.tool(annotations=_MUTATE)
    async def hive_set_tokens(
        id_token: str,
        access_token: str | None = None,
        refresh_token: str | None = None,
        expires_in: int = 3600,
        username: str | None = None,
    ) -> dict[str, Any]:
        """Inject existing Hive Cognito / Beekeeper tokens directly into the local session store.

        Args:
            id_token: Cognito IdToken (used as the Beekeeper Authorization header).
            access_token: Optional Cognito AccessToken (needed for device management).
            refresh_token: Optional Cognito RefreshToken (enables automatic renewal).
            expires_in: Token lifetime in seconds (default 3600).
            username: Optional account email label.
        """
        try:
            return hive.auth.set_tokens(
                id_token=id_token,
                access_token=access_token,
                refresh_token=refresh_token,
                expires_in=expires_in,
                username=username,
            )
        except HiveError as exc:
            return _format_error(exc)

    @mcp.tool(annotations=_MUTATE)
    async def hive_register_device(device_name: str | None = None) -> dict[str, Any]:
        """Confirm and remember this device in AWS Cognito so future logins skip SMS 2FA.

        Args:
            device_name: Optional friendly name for the device (defaults to mcp-hive-<hostname>).
        """
        try:
            return await hive.auth.register_device(device_name=device_name)
        except HiveError as exc:
            return _format_error(exc)

    @mcp.tool(annotations=_DESTRUCTIVE)
    async def hive_forget_device() -> dict[str, Any]:
        """Remove this device from AWS Cognito's remembered devices and clear local device keys."""
        try:
            return await hive.auth.forget_device()
        except HiveError as exc:
            return _format_error(exc)

    @mcp.tool(annotations=_DESTRUCTIVE)
    async def hive_logout(forget_registered_device: bool = False) -> dict[str, Any]:
        """Clear saved Hive session tokens from disk and memory.

        Args:
            forget_registered_device: Also instruct Cognito to forget this remembered device.
        """
        try:
            hive.invalidate_cache()
            return await hive.auth.logout(forget_registered_device=forget_registered_device)
        except HiveError as exc:
            return _format_error(exc)

    # ==================================================================
    # 2. Overview, Discovery & Raw Beekeeper API Tools
    # ==================================================================

    @mcp.tool(annotations=_READ_ONLY)
    async def hive_get_overview(force_refresh: bool = False) -> dict[str, Any]:
        """Get a complete overview of the Hive home: user profile, homes, heating zones, hot water, lights, plugs, sensors, hubs, actions, and holiday mode.

        Args:
            force_refresh: Bypass the short-lived local cache and fetch fresh data from Hive.
        """
        try:
            return await hive.get_overview(force_refresh=force_refresh)
        except HiveError as exc:
            return _format_error(exc)

    @mcp.tool(annotations=_READ_ONLY)
    async def hive_list_products(
        product_type: str | None = None,
        force_refresh: bool = False,
    ) -> dict[str, Any]:
        """List all Hive products (heating, trvcontrol, hotwater, activeplug, lights, sensors, sense).

        Args:
            product_type: Optional Hive product type filter (e.g. 'heating', 'trvcontrol', 'hotwater', 'activeplug', 'colourtuneablelight').
            force_refresh: Bypass local cache and fetch live from Hive.
        """
        try:
            snap = await hive.get_all(force_refresh=force_refresh)
            products = [p for p in snap.get("products", []) if isinstance(p, dict)]
            if product_type:
                wanted = product_type.strip().lower()
                products = [p for p in products if str(p.get("type", "")).lower() == wanted]
            summaries = [
                {
                    "id": p.get("id"),
                    "name": (p.get("state") or {}).get("name"),
                    "type": p.get("type"),
                    "parent": p.get("parent"),
                    "online": (p.get("props") or {}).get("online"),
                    "state_keys": sorted((p.get("state") or {}).keys()),
                }
                for p in products
            ]
            return {"count": len(summaries), "products": summaries}
        except HiveError as exc:
            return _format_error(exc)

    @mcp.tool(annotations=_READ_ONLY)
    async def hive_list_devices(
        device_type: str | None = None,
        force_refresh: bool = False,
    ) -> dict[str, Any]:
        """List all physical Hive hardware devices with online status, battery, model, and firmware version.

        Args:
            device_type: Optional hardware device type filter (e.g. 'hub', 'thermostatui', 'trv', 'boilermodule', 'activeplug').
            force_refresh: Bypass local cache and fetch live from Hive.
        """
        try:
            snap = await hive.get_all(force_refresh=force_refresh)
            devices = [d for d in snap.get("devices", []) if isinstance(d, dict)]
            if device_type:
                wanted = device_type.strip().lower()
                devices = [d for d in devices if str(d.get("type", "")).lower() == wanted]
            summaries = [
                {
                    "id": d.get("id"),
                    "name": (d.get("state") or {}).get("name"),
                    "type": d.get("type"),
                    "parent": d.get("parent"),
                    "online": (d.get("props") or {}).get("online"),
                    "battery": (d.get("props") or {}).get("battery"),
                    "model": (d.get("props") or {}).get("model"),
                    "version": (d.get("props") or {}).get("version"),
                    "signal": (d.get("props") or {}).get("signal"),
                    "last_seen": d.get("lastSeen"),
                }
                for d in devices
            ]
            return {"count": len(summaries), "devices": summaries}
        except HiveError as exc:
            return _format_error(exc)

    @mcp.tool(annotations=_READ_ONLY)
    async def hive_get_product(
        identifier: str,
        force_refresh: bool = True,
    ) -> dict[str, Any]:
        """Get the complete raw Hive product JSON (including full state, props, capabilities, and schedule).

        Args:
            identifier: Product UUID or friendly name (e.g. 'Living Room').
            force_refresh: Fetch fresh state from Hive before returning.
        """
        try:
            product, _ = await hive.resolve_product(identifier, force_refresh=force_refresh)
            return product
        except HiveError as exc:
            return _format_error(exc)

    @mcp.tool(annotations=_MUTATE)
    async def hive_set_node_state(
        product_type: str,
        product_id: str,
        state: dict[str, Any],
    ) -> dict[str, Any]:
        """Low-level state mutation: POST /nodes/{product_type}/{product_id}.

        Useful for advanced properties or emerging Hive energy devices not yet covered by a typed tool.

        Args:
            product_type: Hive product type path segment (e.g. 'heating', 'activeplug', 'colourtuneablelight').
            product_id: Hive product UUID.
            state: JSON object of state fields to post to Beekeeper.
        """
        try:
            resp = await hive.set_node_state(product_type, product_id, state)
            return {
                "updated": True,
                "product_type": product_type,
                "product_id": product_id,
                "payload_sent": state,
                "response": resp,
            }
        except HiveError as exc:
            return _format_error(exc)

    @mcp.tool(annotations=_DESTRUCTIVE)
    async def hive_raw_api_request(
        method: str,
        path: str,
        params: dict[str, Any] | None = None,
        json_body: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Authenticated escape-hatch for any Hive Beekeeper /1.0 endpoint.

        Args:
            method: HTTP method ('GET', 'POST', 'PUT', 'DELETE', 'PATCH').
            path: Relative Beekeeper path starting with '/' (e.g. '/nodes/all', '/holiday-mode', '/actions').
            params: Optional query string parameters.
            json_body: Optional JSON request body.
        """
        try:
            result = await hive.raw_request(method, path, params=params, json_body=json_body)
            return {"method": method.upper(), "path": path, "data": result}
        except HiveError as exc:
            return _format_error(exc)

    # ==================================================================
    # 3. Heating, TRVs, Schedules & Temperature History Tools
    # ==================================================================

    @mcp.tool(annotations=_READ_ONLY)
    async def hive_get_heating_status(
        identifier: str | None = None,
        force_refresh: bool = False,
    ) -> dict[str, Any]:
        """Get current temperature, target temperature, mode, boost, Heat on Demand, and battery for heating zones and TRVs.

        Args:
            identifier: Optional zone/TRV ID or friendly name. Omit to list all heating zones and TRVs.
            force_refresh: Bypass local cache and fetch live from Hive.
        """
        try:
            zones = await hive.get_heating_status(
                identifier=identifier, force_refresh=force_refresh
            )
            return {"count": len(zones), "heating_zones": zones}
        except HiveError as exc:
            return _format_error(exc)

    @mcp.tool(annotations=_MUTATE)
    async def hive_set_heating_temperature(
        identifier: str,
        target_temperature: float,
    ) -> dict[str, Any]:
        """Set target temperature (°C) for a Hive heating thermostat or TRV zone.

        Args:
            identifier: Heating zone or TRV UUID or friendly name.
            target_temperature: Desired target temperature in Celsius (typically 5.0–32.0).
        """
        try:
            return await hive.set_heating_temperature(identifier, target_temperature)
        except HiveError as exc:
            return _format_error(exc)

    @mcp.tool(annotations=_MUTATE)
    async def hive_set_heating_mode(
        identifier: str,
        mode: str,
    ) -> dict[str, Any]:
        """Set operating mode for a Hive heating thermostat or TRV zone.

        Args:
            identifier: Heating zone or TRV UUID or friendly name.
            mode: One of 'SCHEDULE', 'MANUAL', or 'OFF'.
        """
        try:
            return await hive.set_heating_mode(identifier, mode)
        except HiveError as exc:
            return _format_error(exc)

    @mcp.tool(annotations=_MUTATE)
    async def hive_boost_heating(
        identifier: str,
        minutes: int | None = None,
        target_temperature: float | None = None,
        cancel: bool = False,
    ) -> dict[str, Any]:
        """Start or cancel a heating boost on a Hive thermostat or TRV zone.

        Args:
            identifier: Heating zone or TRV UUID or friendly name.
            minutes: Duration in minutes (required when cancel=False, e.g. 30 or 60).
            target_temperature: Boost target temperature in °C (required when cancel=False, e.g. 22.0).
            cancel: Set True to cancel an active boost and restore the previous heating mode.
        """
        try:
            if cancel:
                return await hive.cancel_heating_boost(identifier)
            if minutes is None or target_temperature is None:
                return {
                    "error": "HiveValidationError",
                    "message": "Provide both 'minutes' and 'target_temperature' to start a boost, or set cancel=True.",
                }
            return await hive.start_heating_boost(identifier, minutes, target_temperature)
        except HiveError as exc:
            return _format_error(exc)

    @mcp.tool(annotations=_MUTATE)
    async def hive_set_heat_on_demand(
        identifier: str,
        enabled: bool,
    ) -> dict[str, Any]:
        """Enable or disable Heat on Demand (autoBoost) for a Hive thermostat.

        When enabled, Hive TRVs can automatically call the main thermostat for heat.

        Args:
            identifier: Heating thermostat UUID or friendly name.
            enabled: True to enable Heat on Demand, False to disable.
        """
        try:
            return await hive.set_heat_on_demand(identifier, enabled)
        except HiveError as exc:
            return _format_error(exc)

    @mcp.tool(annotations=_READ_ONLY)
    async def hive_get_temperature_history(
        identifier: str,
        start: str | None = None,
        end: str | None = None,
        hours_back: int = 24,
        time_unit: str = "HOURS",
        rate: int = 1,
    ) -> dict[str, Any]:
        """Fetch historical averaged temperature readings for a Hive heating thermostat zone.

        Args:
            identifier: Heating thermostat UUID or friendly name (not supported on TRV zones).
            start: Optional ISO-8601 UTC start timestamp or epoch milliseconds. Defaults to now - hours_back.
            end: Optional ISO-8601 UTC end timestamp or epoch milliseconds. Defaults to now.
            hours_back: Lookback window in hours when start is omitted (default 24).
            time_unit: Aggregation bucket unit: 'YEARS', 'DAYS', 'HOURS', 'MINUTES', or 'SECONDS'.
            rate: Number of time_unit per bucket (default 1).
        """
        try:
            now = datetime.now(UTC)
            resolved_end: str | int = end if end is not None else int(now.timestamp() * 1000)
            resolved_start: str | int = (
                start
                if start is not None
                else int((now - timedelta(hours=hours_back)).timestamp() * 1000)
            )
            return await hive.get_temperature_history(
                identifier,
                resolved_start,
                resolved_end,
                time_unit=time_unit,
                rate=rate,
            )
        except HiveError as exc:
            return _format_error(exc)

    @mcp.tool(annotations=_READ_ONLY)
    async def hive_get_schedule(identifier: str) -> dict[str, Any]:
        """Get the full 7-day weekly schedule (monday..sunday) for a heating zone, TRV, or hot water product.

        Args:
            identifier: Product UUID or friendly name.
        """
        try:
            return await hive.get_schedule(identifier)
        except HiveError as exc:
            return _format_error(exc)

    @mcp.tool(annotations=_MUTATE)
    async def hive_set_schedule(
        identifier: str,
        schedule: dict[str, Any],
    ) -> dict[str, Any]:
        """Update the full 7-day weekly schedule for a heating zone, TRV, or hot water product.

        Hive requires all seven days ('monday'..'sunday') in one request. Each day is a list of
        slots ``{"start": <minutes past midnight 0..1439>, "value": {"target": <°C>}}`` for heating/TRVs
        or ``{"value": {"status": "ON"|"OFF"}}`` for hot water. Read-back verifies that Hive stored the update.

        Args:
            identifier: Product UUID or friendly name.
            schedule: Complete 7-day schedule dictionary.
        """
        try:
            return await hive.set_schedule(identifier, schedule)
        except HiveError as exc:
            return _format_error(exc)

    # ==================================================================
    # 4. Hot Water Tools
    # ==================================================================

    @mcp.tool(annotations=_READ_ONLY)
    async def hive_get_hotwater_status(
        identifier: str | None = None,
        force_refresh: bool = False,
    ) -> dict[str, Any]:
        """Get status, mode, and boost state for Hive hot water.

        Args:
            identifier: Optional hot water UUID or name. Omit to return all hot water zones.
            force_refresh: Bypass local cache and fetch live from Hive.
        """
        try:
            zones = await hive.get_hotwater_status(
                identifier=identifier, force_refresh=force_refresh
            )
            return {"count": len(zones), "hot_water": zones}
        except HiveError as exc:
            return _format_error(exc)

    @mcp.tool(annotations=_MUTATE)
    async def hive_set_hotwater_mode(
        mode: str,
        identifier: str | None = None,
    ) -> dict[str, Any]:
        """Set Hive hot water mode to SCHEDULE, ON (MANUAL), or OFF.

        Args:
            mode: Desired mode ('SCHEDULE', 'ON', 'MANUAL', or 'OFF').
            identifier: Optional hot water UUID or name (auto-detected if only one exists).
        """
        try:
            return await hive.set_hotwater_mode(identifier, mode)
        except HiveError as exc:
            return _format_error(exc)

    @mcp.tool(annotations=_MUTATE)
    async def hive_boost_hotwater(
        minutes: int | None = None,
        cancel: bool = False,
        identifier: str | None = None,
    ) -> dict[str, Any]:
        """Start or cancel a Hive hot water boost.

        Args:
            minutes: Duration in minutes (e.g. 30 or 60; required when cancel=False).
            cancel: Set True to cancel an active hot water boost and restore its previous mode.
            identifier: Optional hot water UUID or name (auto-detected if only one exists).
        """
        try:
            if cancel:
                return await hive.cancel_hotwater_boost(identifier)
            if minutes is None:
                return {
                    "error": "HiveValidationError",
                    "message": "Provide 'minutes' to start a hot water boost, or set cancel=True.",
                }
            return await hive.start_hotwater_boost(identifier, minutes)
        except HiveError as exc:
            return _format_error(exc)

    # ==================================================================
    # 5. Holiday Mode Tools
    # ==================================================================

    @mcp.tool(annotations=_READ_ONLY)
    async def hive_get_holiday_mode() -> dict[str, Any]:
        """Get the current or scheduled Hive holiday mode configuration."""
        try:
            return await hive.get_holiday_mode()
        except HiveError as exc:
            return _format_error(exc)

    @mcp.tool(annotations=_MUTATE)
    async def hive_set_holiday_mode(
        start: str,
        end: str,
        temperature: float = 10.0,
    ) -> dict[str, Any]:
        """Schedule Hive holiday mode to hold a frost-protection temperature while away.

        Args:
            start: Start datetime in ISO-8601 format (e.g. '2026-12-20T09:00:00Z') or epoch ms.
            end: End datetime in ISO-8601 format (e.g. '2026-12-27T18:00:00Z') or epoch ms.
            temperature: Frost-protection temperature in °C (5.0–32.0, default 10.0).
        """
        try:
            return await hive.set_holiday_mode(start, end, temperature)
        except HiveError as exc:
            return _format_error(exc)

    @mcp.tool(annotations=_DESTRUCTIVE)
    async def hive_cancel_holiday_mode() -> dict[str, Any]:
        """Cancel any active or scheduled Hive holiday mode."""
        try:
            return await hive.cancel_holiday_mode()
        except HiveError as exc:
            return _format_error(exc)

    # ==================================================================
    # 6. Smart Plugs & Live Power Monitoring Tools
    # ==================================================================

    @mcp.tool(annotations=_READ_ONLY)
    async def hive_get_plugs(
        identifier: str | None = None,
        force_refresh: bool = False,
    ) -> dict[str, Any]:
        """List Hive Active Plugs with ON/OFF state, online status, and live power consumption (Watts).

        Args:
            identifier: Optional plug UUID or friendly name. Omit to list all plugs.
            force_refresh: Bypass local cache and fetch live from Hive.
        """
        try:
            plugs = await hive.get_plugs(identifier=identifier, force_refresh=force_refresh)
            total_watts = sum(
                float(p["power_consumption_watts"])
                for p in plugs
                if isinstance(p.get("power_consumption_watts"), (int, float))
            )
            return {
                "count": len(plugs),
                "total_power_watts": round(total_watts, 2),
                "plugs": plugs,
            }
        except HiveError as exc:
            return _format_error(exc)

    @mcp.tool(annotations=_MUTATE)
    async def hive_set_plug_state(identifier: str, on: bool) -> dict[str, Any]:
        """Turn a Hive Active Plug ON or OFF.

        Args:
            identifier: Smart plug UUID or friendly name.
            on: True to turn ON, False to turn OFF.
        """
        try:
            return await hive.set_plug_state(identifier, on)
        except HiveError as exc:
            return _format_error(exc)

    # ==================================================================
    # 7. Smart Lights Tools
    # ==================================================================

    @mcp.tool(annotations=_READ_ONLY)
    async def hive_get_lights(
        identifier: str | None = None,
        force_refresh: bool = False,
    ) -> dict[str, Any]:
        """List Hive lights (warm white, tuneable white, colour tuneable) with brightness, colour temp, and colour.

        Args:
            identifier: Optional light UUID or friendly name. Omit to list all lights.
            force_refresh: Bypass local cache and fetch live from Hive.
        """
        try:
            lights = await hive.get_lights(identifier=identifier, force_refresh=force_refresh)
            return {"count": len(lights), "lights": lights}
        except HiveError as exc:
            return _format_error(exc)

    @mcp.tool(annotations=_MUTATE)
    async def hive_set_light_state(
        identifier: str,
        on: bool | None = None,
        brightness: int | None = None,
        color_temp_kelvin: int | None = None,
        color_temp_mireds: int | None = None,
        hsv: list[int] | None = None,
        rgb: list[int] | None = None,
    ) -> dict[str, Any]:
        """Control a Hive light's power state, brightness, white colour temperature, or RGB/HSV colour.

        Args:
            identifier: Light UUID or friendly name.
            on: True to turn ON, False to turn OFF.
            brightness: Brightness percentage (1–100).
            color_temp_kelvin: White colour temperature in Kelvin (2000–7000; tuneable & colour lights).
            color_temp_mireds: White colour temperature in mireds (140–500; alternative to Kelvin).
            hsv: Colour as [hue (0-360), saturation (0-100), value (0-100)] (colour lights only).
            rgb: Colour as [red (0-255), green (0-255), blue (0-255)] (colour lights only).
        """
        try:
            return await hive.set_light_state(
                identifier,
                on=on,
                brightness=brightness,
                color_temp_kelvin=color_temp_kelvin,
                color_temp_mireds=color_temp_mireds,
                hsv=hsv,
                rgb=rgb,
            )
        except HiveError as exc:
            return _format_error(exc)

    # ==================================================================
    # 8. Sensors, Hubs & Sensor Event History Tools
    # ==================================================================

    @mcp.tool(annotations=_READ_ONLY)
    async def hive_get_sensors_and_hubs(force_refresh: bool = False) -> dict[str, Any]:
        """Get all motion sensors, door/window contact sensors, Hive Hubs, and Hive Sense detectors (smoke/CO, dog bark, glass break).

        Args:
            force_refresh: Bypass local cache and fetch live from Hive.
        """
        try:
            return await hive.get_sensors_and_hubs(force_refresh=force_refresh)
        except HiveError as exc:
            return _format_error(exc)

    @mcp.tool(annotations=_READ_ONLY)
    async def hive_get_sensor_events(
        identifier: str,
        from_time: str | None = None,
        to_time: str | None = None,
        hours_back: int = 24,
    ) -> dict[str, Any]:
        """Fetch historical motion or contact events for a Hive sensor.

        Args:
            identifier: Motion or contact sensor UUID or friendly name.
            from_time: Start ISO-8601 timestamp or epoch milliseconds (defaults to now - hours_back).
            to_time: End ISO-8601 timestamp or epoch milliseconds (defaults to now).
            hours_back: Lookback window in hours if from_time is omitted (default 24).
        """
        try:
            now = datetime.now(UTC)
            resolved_to: str | int = to_time if to_time is not None else int(now.timestamp() * 1000)
            resolved_from: str | int = (
                from_time
                if from_time is not None
                else int((now - timedelta(hours=hours_back)).timestamp() * 1000)
            )
            return await hive.get_sensor_events(identifier, resolved_from, resolved_to)
        except HiveError as exc:
            return _format_error(exc)

    # ==================================================================
    # 9. Hive Actions (Automations) Tools
    # ==================================================================

    @mcp.tool(annotations=_READ_ONLY)
    async def hive_list_actions(force_refresh: bool = False) -> dict[str, Any]:
        """List all Hive Actions (automations and Quick Actions) with their enabled state.

        Args:
            force_refresh: Bypass local cache and fetch live from Hive.
        """
        try:
            snap = await hive.get_all(force_refresh=force_refresh)
            actions = [a for a in snap.get("actions", []) if isinstance(a, dict)]
            return {
                "count": len(actions),
                "actions": [
                    {
                        "id": a.get("id"),
                        "name": a.get("name"),
                        "enabled": a.get("enabled"),
                        "type": a.get("type"),
                        "last_triggered": a.get("lastTriggered"),
                    }
                    for a in actions
                ],
            }
        except HiveError as exc:
            return _format_error(exc)

    @mcp.tool(annotations=_MUTATE)
    async def hive_set_action_enabled(identifier: str, enabled: bool) -> dict[str, Any]:
        """Enable or disable a Hive Action automation.

        Args:
            identifier: Hive Action UUID or friendly name.
            enabled: True to enable, False to disable.
        """
        try:
            return await hive.set_action_enabled(identifier, enabled)
        except HiveError as exc:
            return _format_error(exc)

    # ==================================================================
    # 10. Hive Weather Tool
    # ==================================================================

    @mcp.tool(annotations=_READ_ONLY)
    async def hive_get_weather(
        postcode: str | None = None,
        country: str | None = None,
        lat: float | None = None,
        lon: float | None = None,
    ) -> dict[str, Any]:
        """Get local weather from Hive's Weather API.

        When no location parameters are passed, automatically uses the postcode/coordinates
        from the authenticated Hive home profile.

        Args:
            postcode: Optional postal code (e.g. 'SW1A 2AA').
            country: Optional ISO 2-letter country code (default 'GB').
            lat: Optional latitude.
            lon: Optional longitude.
        """
        try:
            return await hive.get_weather(
                postcode=postcode,
                country=country,
                lat=lat,
                lon=lon,
            )
        except HiveError as exc:
            return _format_error(exc)

    # ==================================================================
    # MCP Resources
    # ==================================================================

    @mcp.resource(
        "hive://status",
        name="Hive Authentication Status",
        description="Current Hive authentication state, token expiry, and remembered-device info.",
        mime_type="application/json",
    )
    async def resource_status() -> str:
        return json.dumps(hive.auth.state.to_safe_summary(), indent=2)

    @mcp.resource(
        "hive://overview",
        name="Hive Home Overview",
        description="Complete live overview of all Hive heating zones, hot water, lights, plugs, sensors, hubs, and actions.",
        mime_type="application/json",
    )
    async def resource_overview() -> str:
        try:
            return json.dumps(await hive.get_overview(), indent=2)
        except HiveError as exc:
            return json.dumps(_format_error(exc), indent=2)

    @mcp.resource(
        "hive://products",
        name="Hive Products",
        description="Raw list of all Hive products from Beekeeper /products.",
        mime_type="application/json",
    )
    async def resource_products() -> str:
        try:
            return json.dumps(await hive.get_products(), indent=2)
        except HiveError as exc:
            return json.dumps(_format_error(exc), indent=2)

    @mcp.resource(
        "hive://devices",
        name="Hive Physical Devices",
        description="Raw list of all physical Hive hardware devices from Beekeeper /devices.",
        mime_type="application/json",
    )
    async def resource_devices() -> str:
        try:
            return json.dumps(await hive.get_devices(), indent=2)
        except HiveError as exc:
            return json.dumps(_format_error(exc), indent=2)

    @mcp.resource(
        "hive://actions",
        name="Hive Actions",
        description="Raw list of all Hive Actions / automations from Beekeeper /actions.",
        mime_type="application/json",
    )
    async def resource_actions() -> str:
        try:
            return json.dumps(await hive.get_actions(), indent=2)
        except HiveError as exc:
            return json.dumps(_format_error(exc), indent=2)

    # ==================================================================
    # MCP Prompts
    # ==================================================================

    @mcp.prompt(
        name="hive_energy_audit",
        description="Analyze current Hive heating zones, schedules, active plug power draw, and weather to recommend energy savings.",
    )
    def prompt_energy_audit() -> str:
        return (
            "Perform a home energy audit using the Hive MCP tools:\n"
            "1. Call hive_get_overview and hive_get_weather.\n"
            "2. For each heating zone, inspect current vs target temperature, active boosts, "
            "Heat on Demand settings, and weekly schedule (hive_get_schedule).\n"
            "3. Inspect hive_get_plugs for high live wattage or plugs left ON unexpectedly.\n"
            "4. Inspect hive_get_sensors_and_hubs for low battery devices or open contact sensors.\n"
            "5. Summarize total live plug load, heating efficiency observations, and actionable "
            "recommendations (ask before applying any state or schedule changes)."
        )

    @mcp.prompt(
        name="hive_leaving_home",
        description="Check lights, smart plugs, door/window sensors, heating, and optionally schedule holiday mode before leaving home.",
    )
    def prompt_leaving_home(return_date: str = "") -> str:
        holiday_hint = (
            f"Offer to schedule holiday mode until {return_date} at a frost-protection temperature (e.g. 10°C)."
            if return_date
            else "Ask if the user wants to turn heating/hot water off or schedule holiday mode."
        )
        return (
            "Run a leaving-home safety and energy check using the Hive MCP tools:\n"
            "1. Call hive_get_overview.\n"
            "2. Report any lights or smart plugs currently ON.\n"
            "3. Report any contact sensors currently OPEN.\n"
            "4. Report current heating and hot water modes/boosts.\n"
            f"5. {holiday_hint}\n"
            "Confirm with the user before making changes."
        )

    # ==================================================================
    # Health Route (Streamable HTTP / SSE)
    # ==================================================================

    @mcp.custom_route("/health", methods=["GET"])
    async def health_check(_request: Request) -> JSONResponse:
        return JSONResponse(
            {
                "status": "ok",
                "server": "mcp-hive",
                "version": __version__,
                "authenticated": hive.auth.state.has_tokens,
            }
        )

    return mcp


class _BearerAuthMiddleware:
    """ASGI middleware enforcing `Authorization: Bearer <api_key>` on HTTP MCP routes."""

    def __init__(
        self, app: ASGIApp, api_key: str, *, exempt_paths: frozenset[str] = frozenset({"/health"})
    ):
        self.app = app
        self.api_key = api_key
        self.exempt_paths = exempt_paths

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http" or scope.get("path") in self.exempt_paths:
            await self.app(scope, receive, send)
            return

        headers = {k.lower(): v for k, v in scope.get("headers", [])}
        auth_header = headers.get(b"authorization", b"").decode("latin-1")
        scheme, _, token = auth_header.partition(" ")
        if scheme.lower() != "bearer" or not hmac.compare_digest(token, self.api_key):
            resp = JSONResponse(
                {
                    "error": "Unauthorized",
                    "message": "Valid Authorization: Bearer <token> header required.",
                },
                status_code=401,
                headers={"WWW-Authenticate": "Bearer"},
            )
            await resp(scope, receive, send)
            return

        await self.app(scope, receive, send)


def create_streamable_http_app(
    client: HiveClient | None = None,
    *,
    host: str | None = None,
    streamable_http_path: str | None = None,
    stateless_http: bool | None = None,
    json_response: bool | None = None,
    api_key: str | None = None,
    allowed_hosts: list[str] | None = None,
    allowed_origins: list[str] | None = None,
    log_level: str | None = None,
) -> ASGIApp:
    """Build a Streamable HTTP ASGI app (usable directly with uvicorn `--factory`)."""
    resolved_host = host or os.environ.get("MCP_HIVE_HOST", "127.0.0.1")
    resolved_path = streamable_http_path or os.environ.get("MCP_HIVE_PATH", "/mcp")
    resolved_stateless = (
        stateless_http
        if stateless_http is not None
        else os.environ.get("MCP_HIVE_STATELESS", "").lower() in ("1", "true", "yes")
    )
    resolved_json = (
        json_response
        if json_response is not None
        else os.environ.get("MCP_HIVE_JSON_RESPONSE", "").lower() in ("1", "true", "yes")
    )
    resolved_api_key = api_key if api_key is not None else os.environ.get("MCP_HIVE_API_KEY")
    resolved_log_level = log_level or os.environ.get("MCP_HIVE_LOG_LEVEL", "INFO")

    env_hosts = os.environ.get("MCP_HIVE_ALLOWED_HOSTS", "").strip()
    hosts_list = (
        allowed_hosts
        if allowed_hosts is not None
        else ([h.strip() for h in env_hosts.split(",") if h.strip()] if env_hosts else None)
    )
    env_origins = os.environ.get("MCP_HIVE_ALLOWED_ORIGINS", "").strip()
    origins_list = (
        allowed_origins
        if allowed_origins is not None
        else ([o.strip() for o in env_origins.split(",") if o.strip()] if env_origins else None)
    )

    transport_security: TransportSecuritySettings | None = None
    if hosts_list or origins_list:
        transport_security = TransportSecuritySettings(
            enable_dns_rebinding_protection=True,
            allowed_hosts=hosts_list or ["127.0.0.1:*", "localhost:*", "[::1]:*"],
            allowed_origins=origins_list
            or ["http://127.0.0.1:*", "http://localhost:*", "http://[::1]:*"],
        )

    mcp = create_server(client=client, log_level=resolved_log_level)
    app: Starlette | ASGIApp = mcp.streamable_http_app(
        streamable_http_path=resolved_path,
        json_response=resolved_json,
        stateless_http=resolved_stateless,
        transport_security=transport_security,
        host=resolved_host,
    )
    if resolved_api_key:
        app = _BearerAuthMiddleware(app, resolved_api_key)
    return app
