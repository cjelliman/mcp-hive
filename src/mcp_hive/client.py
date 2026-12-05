"""Async HTTP client wrapping the reverse-engineered Hive Home Beekeeper & Weather APIs."""

from __future__ import annotations

import colorsys
import logging
import os
import time
from datetime import UTC, datetime
from typing import Any
from urllib.parse import quote

import httpx

from .auth import HiveAuthManager
from .exceptions import (
    HiveApiError,
    HiveNotFoundError,
    HiveReauthRequiredError,
    HiveValidationError,
)

_LOGGER = logging.getLogger(__name__)

BEEKEEPER_BASE_URL = "https://beekeeper-uk.hivehome.com/1.0"
WEATHER_BASE_URL = "https://weather.prod.bgchprod.info/weather"
DEFAULT_USER_AGENT = "Hive/12.04.0 iOS/18.3.1 Apple"

HEATING_TYPES = frozenset({"heating", "trvcontrol", "nathermostat"})
HOTWATER_TYPES = frozenset({"hotwater"})
LIGHT_TYPES = frozenset({"warmwhitelight", "tuneablelight", "colourtuneablelight"})
PLUG_TYPES = frozenset({"activeplug"})
SENSOR_TYPES = frozenset({"motionsensor", "contactsensor"})
HUB_TYPES = frozenset({"hub", "sense"})

WEEKDAYS = (
    "monday",
    "tuesday",
    "wednesday",
    "thursday",
    "friday",
    "saturday",
    "sunday",
)
MINUTES_PER_DAY = 1440
SCHEDULE_VALUE_KEYS: dict[str, str] = {
    "heating": "target",
    "trvcontrol": "target",
    "nathermostat": "target",
    "hotwater": "status",
}
VALID_HISTORY_TIME_UNITS = frozenset({"YEARS", "DAYS", "HOURS", "MINUTES", "SECONDS"})
VALID_HEATING_MODES = frozenset({"SCHEDULE", "MANUAL", "OFF"})
VALID_HOTWATER_MODES = frozenset({"SCHEDULE", "ON", "MANUAL", "OFF"})


def _minutes_to_hhmm(minutes: int) -> str:
    hours, mins = divmod(minutes, 60)
    return f"{hours:02d}:{mins:02d}"


def _parse_iso_to_epoch_ms(value: str | int) -> int:
    """Accept an ISO-8601 datetime string or epoch milliseconds integer."""
    if isinstance(value, int) and not isinstance(value, bool):
        return value
    if not isinstance(value, str) or not value.strip():
        raise HiveValidationError(f"Invalid timestamp: {value!r}")
    raw = value.strip()
    if raw.isdigit():
        return int(raw)
    if raw.endswith("Z"):
        raw = raw[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(raw)
    except ValueError as exc:
        raise HiveValidationError(
            f"Timestamp {value!r} must be an ISO-8601 datetime or epoch milliseconds."
        ) from exc
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=UTC)
    return int(dt.timestamp() * 1000)


class HiveClient:
    """Async client for all Hive Home Energy & IoT APIs."""

    def __init__(
        self,
        auth: HiveAuthManager | None = None,
        *,
        base_url: str | None = None,
        weather_url: str = WEATHER_BASE_URL,
        timeout: float = 15.0,
        cache_ttl_seconds: float = 5.0,
    ):
        self.auth = auth or HiveAuthManager()
        self.base_url = (
            base_url or os.environ.get("HIVE_API_BASE_URL") or BEEKEEPER_BASE_URL
        ).rstrip("/")
        self.weather_url = weather_url.rstrip("/")
        self.timeout = timeout
        self.cache_ttl_seconds = cache_ttl_seconds

        self._http: httpx.AsyncClient | None = None
        self._snapshot_cache: dict[str, Any] | None = None
        self._snapshot_timestamp: float = 0.0

    def _get_http_client(self) -> httpx.AsyncClient:
        if self._http is None or self._http.is_closed:
            self._http = httpx.AsyncClient(timeout=self.timeout)
        return self._http

    async def aclose(self) -> None:
        if self._http is not None and not self._http.is_closed:
            await self._http.aclose()
            self._http = None

    def invalidate_cache(self) -> None:
        """Clear cached /nodes/all snapshot after any state mutation."""
        self._snapshot_cache = None
        self._snapshot_timestamp = 0.0

    async def _request(
        self,
        method: str,
        url: str,
        *,
        params: dict[str, Any] | None = None,
        json_body: Any = None,
        retry_on_auth: bool = True,
    ) -> Any:
        """Send an authenticated request to Hive, refreshing tokens once on 401/403."""
        token = await self.auth.ensure_valid_token()
        headers = {
            "Accept": "*/*",
            "Content-Type": "application/json",
            "User-Agent": DEFAULT_USER_AGENT,
            "Authorization": token,
        }

        client = self._get_http_client()
        try:
            resp = await client.request(
                method.upper(),
                url,
                headers=headers,
                params=params,
                json=json_body,
            )
        except httpx.HTTPError as exc:
            raise HiveApiError(f"Network error calling {method.upper()} {url}: {exc}") from exc

        if resp.status_code in (401, 403):
            if retry_on_auth and self.auth.state.refresh_token:
                _LOGGER.info(
                    "Hive API returned %s; refreshing Cognito token and retrying once.",
                    resp.status_code,
                )
                await self.auth.refresh_tokens(force=True)
                return await self._request(
                    method,
                    url,
                    params=params,
                    json_body=json_body,
                    retry_on_auth=False,
                )
            raise HiveReauthRequiredError(
                f"Hive rejected token with HTTP {resp.status_code} calling {url}. Please re-authenticate."
            )

        if not (200 <= resp.status_code < 300):
            raise HiveApiError(
                f"Hive API error HTTP {resp.status_code} calling {method.upper()} {url}: {resp.text[:300]}",
                status_code=resp.status_code,
                body=resp.text,
            )

        if not resp.content:
            return {"status": resp.status_code}

        try:
            return resp.json()
        except ValueError:
            return {"status": resp.status_code, "text": resp.text}

    # ------------------------------------------------------------------
    # Discovery & Raw Beekeeper Endpoints
    # ------------------------------------------------------------------

    async def get_all(self, *, force_refresh: bool = False) -> dict[str, Any]:
        """Fetch /nodes/all?products=true&devices=true&actions=true."""
        now = time.monotonic()
        if (
            not force_refresh
            and self._snapshot_cache is not None
            and (now - self._snapshot_timestamp) < self.cache_ttl_seconds
        ):
            return self._snapshot_cache

        url = f"{self.base_url}/nodes/all"
        data = await self._request(
            "GET",
            url,
            params={"products": "true", "devices": "true", "actions": "true"},
        )
        if isinstance(data, dict):
            self._snapshot_cache = data
            self._snapshot_timestamp = time.monotonic()
        return data

    async def get_products(self) -> list[dict[str, Any]]:
        """Fetch GET /products."""
        data = await self._request("GET", f"{self.base_url}/products")
        return data if isinstance(data, list) else data.get("products", [])

    async def get_devices(self) -> list[dict[str, Any]]:
        """Fetch GET /devices."""
        data = await self._request("GET", f"{self.base_url}/devices")
        return data if isinstance(data, list) else data.get("devices", [])

    async def get_actions(self) -> list[dict[str, Any]]:
        """Fetch GET /actions."""
        data = await self._request("GET", f"{self.base_url}/actions")
        return data if isinstance(data, list) else data.get("actions", [])

    async def set_node_state(
        self,
        product_type: str,
        product_id: str,
        state_payload: dict[str, Any],
    ) -> Any:
        """Send POST /nodes/{product_type}/{product_id} with a JSON state payload."""
        if not product_type or "/" in product_type or not product_id or "/" in product_id:
            raise HiveValidationError(
                "product_type and product_id must be non-empty path segments."
            )
        url = f"{self.base_url}/nodes/{quote(product_type, safe='')}/{quote(product_id, safe='')}"
        result = await self._request("POST", url, json_body=state_payload)
        self.invalidate_cache()
        return result

    async def raw_request(
        self,
        method: str,
        path: str,
        *,
        params: dict[str, Any] | None = None,
        json_body: dict[str, Any] | list[Any] | None = None,
    ) -> Any:
        """Send an authenticated request to any Hive Beekeeper /1.0/... path."""
        upper_method = method.strip().upper()
        if upper_method not in {"GET", "POST", "PUT", "DELETE", "PATCH"}:
            raise HiveValidationError(f"Unsupported HTTP method: {method!r}")

        cleaned = path.strip()
        if not cleaned.startswith("/") or "://" in cleaned or ".." in cleaned:
            raise HiveValidationError(
                "Path must be a relative Beekeeper path starting with '/' (e.g. '/nodes/all')."
            )
        url = f"{self.base_url}{cleaned}"
        result = await self._request(upper_method, url, params=params, json_body=json_body)
        if upper_method != "GET":
            self.invalidate_cache()
        return result

    # ------------------------------------------------------------------
    # Resolution & Enrichment Helpers
    # ------------------------------------------------------------------

    @staticmethod
    def _index_devices(snapshot: dict[str, Any]) -> dict[str, dict[str, Any]]:
        return {
            d["id"]: d for d in snapshot.get("devices", []) if isinstance(d, dict) and "id" in d
        }

    @staticmethod
    def _find_linked_device(
        product: dict[str, Any],
        devices_by_id: dict[str, dict[str, Any]],
    ) -> dict[str, Any] | None:
        pid = product.get("id")
        if pid in devices_by_id:
            return devices_by_id[pid]
        parent_id = product.get("parent")
        if parent_id and parent_id in devices_by_id:
            return devices_by_id[parent_id]
        # TRV / thermostat UI devices often link via props.trvs or matching parent.
        for dev in devices_by_id.values():
            if dev.get("parent") == parent_id and dev.get("type") in ("thermostatui", "trv"):
                return dev
        return None

    async def resolve_product(
        self,
        identifier: str,
        *,
        expected_types: frozenset[str] | None = None,
        force_refresh: bool = False,
    ) -> tuple[dict[str, Any], dict[str, Any]]:
        """Resolve a product by exact ID, exact name (case-insensitive), or unique substring.

        Returns ``(product, full_snapshot)``.
        """
        snapshot = await self.get_all(force_refresh=force_refresh)
        products = [
            p
            for p in snapshot.get("products", [])
            if isinstance(p, dict) and (expected_types is None or p.get("type") in expected_types)
        ]

        query = identifier.strip()
        query_lower = query.lower()

        # 1. Exact ID match
        for p in products:
            if p.get("id") == query:
                return p, snapshot

        # 2. Exact name match (case-insensitive)
        exact_name = [
            p
            for p in products
            if str(p.get("state", {}).get("name", "")).strip().lower() == query_lower
        ]
        if len(exact_name) == 1:
            return exact_name[0], snapshot
        if len(exact_name) > 1:
            options = [f"{p.get('state', {}).get('name')} ({p.get('id')})" for p in exact_name]
            raise HiveValidationError(
                f"Multiple Hive products match {identifier!r}: {', '.join(options)}. Please specify by ID."
            )

        # 3. Substring match
        partial = [
            p for p in products if query_lower in str(p.get("state", {}).get("name", "")).lower()
        ]
        if len(partial) == 1:
            return partial[0], snapshot
        if len(partial) > 1:
            options = [f"{p.get('state', {}).get('name')} ({p.get('id')})" for p in partial]
            raise HiveValidationError(
                f"Ambiguous product {identifier!r}; matches: {', '.join(options)}. Please specify by ID."
            )

        available = [
            f"{p.get('state', {}).get('name', p.get('id'))} [{p.get('type')}] ({p.get('id')})"
            for p in products
        ]
        raise HiveNotFoundError(
            f"No Hive product matching {identifier!r} found. Available: {', '.join(available) or 'none'}"
        )

    async def resolve_action(self, identifier: str) -> dict[str, Any]:
        """Resolve a Hive Action by ID or name."""
        snapshot = await self.get_all(force_refresh=True)
        actions = [a for a in snapshot.get("actions", []) if isinstance(a, dict)]
        query = identifier.strip()
        query_lower = query.lower()

        for action in actions:
            if action.get("id") == query:
                return action

        exact = [a for a in actions if str(a.get("name", "")).strip().lower() == query_lower]
        if len(exact) == 1:
            return exact[0]

        partial = [a for a in actions if query_lower in str(a.get("name", "")).lower()]
        if len(partial) == 1:
            return partial[0]
        if len(partial) > 1:
            options = [f"{a.get('name')} ({a.get('id')})" for a in partial]
            raise HiveValidationError(
                f"Ambiguous action {identifier!r}; matches: {', '.join(options)}."
            )

        available = [f"{a.get('name', a.get('id'))} ({a.get('id')})" for a in actions]
        raise HiveNotFoundError(
            f"No Hive action matching {identifier!r} found. Available: {', '.join(available) or 'none'}"
        )

    # ------------------------------------------------------------------
    # Overview
    # ------------------------------------------------------------------

    async def get_overview(self, *, force_refresh: bool = False) -> dict[str, Any]:
        """Return a structured summary of the entire Hive home."""
        snapshot = await self.get_all(force_refresh=force_refresh)
        user = snapshot.get("user") or {}
        homes = snapshot.get("homes")
        homes_list = homes.get("homes", []) if isinstance(homes, dict) else (homes or [])

        return {
            "user": {
                "id": user.get("id"),
                "username": user.get("username"),
                "name": " ".join(p for p in (user.get("firstName"), user.get("lastName")) if p)
                or None,
                "postcode": user.get("postcode"),
                "country_code": user.get("countryCode"),
                "timezone": user.get("timezone"),
                "temperature_unit": user.get("temperatureUnit", "C"),
            },
            "homes": [
                {"id": h.get("id"), "name": h.get("name")}
                for h in homes_list
                if isinstance(h, dict)
            ],
            "holiday_mode": snapshot.get("holidayMode"),
            "heating_zones": await self.get_heating_status(snapshot=snapshot),
            "hot_water": await self.get_hotwater_status(snapshot=snapshot),
            "lights": await self.get_lights(snapshot=snapshot),
            "plugs": await self.get_plugs(snapshot=snapshot),
            "sensors_and_hubs": await self.get_sensors_and_hubs(snapshot=snapshot),
            "actions": [
                {
                    "id": a.get("id"),
                    "name": a.get("name"),
                    "enabled": a.get("enabled"),
                    "type": a.get("type"),
                }
                for a in snapshot.get("actions", [])
                if isinstance(a, dict)
            ],
            "alerts_count": len(snapshot.get("alerts") or []),
            "counts": {
                "products": len(snapshot.get("products") or []),
                "devices": len(snapshot.get("devices") or []),
                "actions": len(snapshot.get("actions") or []),
            },
        }

    # ------------------------------------------------------------------
    # Heating & TRVs
    # ------------------------------------------------------------------

    def _format_heating(
        self,
        product: dict[str, Any],
        devices_by_id: dict[str, dict[str, Any]],
    ) -> dict[str, Any]:
        state = product.get("state") or {}
        props = product.get("props") or {}
        device = self._find_linked_device(product, devices_by_id) or {}
        dev_props = device.get("props") or {}

        boost_val = state.get("boost")
        boost_active = boost_val is not None and boost_val is not False and boost_val != 0
        raw_mode = state.get("mode")
        effective_mode = (
            (props.get("previous") or {}).get("mode", "BOOST") if raw_mode == "BOOST" else raw_mode
        )
        min_temp = props.get("minHeat", 5) if product.get("type") == "nathermostat" else 5
        max_temp = props.get("maxHeat", 32) if product.get("type") == "nathermostat" else 32

        current_temp = props.get("temperature")
        target_temp = state.get("target")
        return {
            "id": product.get("id"),
            "name": state.get("name") or product.get("id"),
            "type": product.get("type"),
            "online": props.get("online", dev_props.get("online")),
            "current_temperature": current_temp,
            "target_temperature": target_temp,
            "mode": effective_mode,
            "raw_mode": raw_mode,
            "is_heating": bool(props.get("working"))
            if "working" in props
            else (
                current_temp is not None and target_temp is not None and current_temp < target_temp
            ),
            "boost_active": boost_active,
            "boost_minutes_remaining": boost_val if boost_active else None,
            "heat_on_demand_active": (props.get("autoBoost") or {}).get("active"),
            "heat_on_demand_mode": state.get("autoBoost"),
            "min_temperature": min_temp,
            "max_temperature": max_temp,
            "battery": dev_props.get("battery"),
            "model": props.get("model") or dev_props.get("model"),
        }

    async def get_heating_status(
        self,
        identifier: str | None = None,
        *,
        snapshot: dict[str, Any] | None = None,
        force_refresh: bool = False,
    ) -> list[dict[str, Any]]:
        """Get status for all heating zones and TRVs, or a specific one."""
        if identifier:
            product, snap = await self.resolve_product(
                identifier, expected_types=HEATING_TYPES, force_refresh=force_refresh
            )
            devices_by_id = self._index_devices(snap)
            return [self._format_heating(product, devices_by_id)]

        snap = snapshot or await self.get_all(force_refresh=force_refresh)
        devices_by_id = self._index_devices(snap)
        return [
            self._format_heating(p, devices_by_id)
            for p in snap.get("products", [])
            if isinstance(p, dict) and p.get("type") in HEATING_TYPES
        ]

    async def set_heating_temperature(
        self,
        identifier: str,
        target_temperature: float,
    ) -> dict[str, Any]:
        """Set target temperature (°C) for a heating zone or TRV."""
        product, _ = await self.resolve_product(identifier, expected_types=HEATING_TYPES)
        props = product.get("props") or {}
        min_temp = props.get("minHeat", 5) if product.get("type") == "nathermostat" else 5
        max_temp = props.get("maxHeat", 32) if product.get("type") == "nathermostat" else 32

        if not (min_temp <= target_temperature <= max_temp):
            raise HiveValidationError(
                f"Target temperature {target_temperature}°C is outside allowed range [{min_temp}, {max_temp}]."
            )

        resp = await self.set_node_state(
            product["type"], product["id"], {"target": target_temperature}
        )
        return {
            "updated": True,
            "id": product["id"],
            "name": (product.get("state") or {}).get("name"),
            "target_temperature": target_temperature,
            "response": resp,
        }

    async def set_heating_mode(self, identifier: str, mode: str) -> dict[str, Any]:
        """Set heating mode to SCHEDULE, MANUAL, or OFF."""
        upper = mode.strip().upper()
        if upper not in VALID_HEATING_MODES:
            raise HiveValidationError(
                f"Invalid heating mode {mode!r}. Expected one of {sorted(VALID_HEATING_MODES)}."
            )
        product, _ = await self.resolve_product(identifier, expected_types=HEATING_TYPES)
        resp = await self.set_node_state(product["type"], product["id"], {"mode": upper})
        return {
            "updated": True,
            "id": product["id"],
            "name": (product.get("state") or {}).get("name"),
            "mode": upper,
            "response": resp,
        }

    async def start_heating_boost(
        self,
        identifier: str,
        minutes: int,
        target_temperature: float,
    ) -> dict[str, Any]:
        """Start a heating boost for ``minutes`` at ``target_temperature`` (°C)."""
        if minutes <= 0:
            raise HiveValidationError("Boost duration minutes must be greater than 0.")
        product, _ = await self.resolve_product(identifier, expected_types=HEATING_TYPES)
        props = product.get("props") or {}
        min_temp = props.get("minHeat", 5) if product.get("type") == "nathermostat" else 5
        max_temp = props.get("maxHeat", 32) if product.get("type") == "nathermostat" else 32
        if not (min_temp <= target_temperature <= max_temp):
            raise HiveValidationError(
                f"Boost target {target_temperature}°C is outside allowed range [{min_temp}, {max_temp}]."
            )

        resp = await self.set_node_state(
            product["type"],
            product["id"],
            {"mode": "BOOST", "boost": int(minutes), "target": target_temperature},
        )
        return {
            "boost_started": True,
            "id": product["id"],
            "name": (product.get("state") or {}).get("name"),
            "minutes": int(minutes),
            "target_temperature": target_temperature,
            "response": resp,
        }

    async def cancel_heating_boost(self, identifier: str) -> dict[str, Any]:
        """Cancel an active heating boost and restore the previous heating mode."""
        product, _ = await self.resolve_product(
            identifier, expected_types=HEATING_TYPES, force_refresh=True
        )
        state = product.get("state") or {}
        props = product.get("props") or {}
        if not state.get("boost"):
            return {
                "boost_cancelled": False,
                "message": "Heating boost is not currently active.",
                "id": product["id"],
                "name": state.get("name"),
            }

        previous = props.get("previous") or {}
        prev_mode = previous.get("mode") or "SCHEDULE"
        payload: dict[str, Any] = {"mode": prev_mode}
        if prev_mode in ("MANUAL", "OFF"):
            payload["target"] = previous.get("target") or 7

        resp = await self.set_node_state(product["type"], product["id"], payload)
        return {
            "boost_cancelled": True,
            "id": product["id"],
            "name": state.get("name"),
            "restored": payload,
            "response": resp,
        }

    async def set_heat_on_demand(self, identifier: str, enabled: bool) -> dict[str, Any]:
        """Enable or disable Heat on Demand (autoBoost) on a Hive thermostat."""
        product, _ = await self.resolve_product(identifier, expected_types=HEATING_TYPES)
        auto_boost = "ENABLED" if enabled else "DISABLED"
        resp = await self.set_node_state(product["type"], product["id"], {"autoBoost": auto_boost})
        return {
            "updated": True,
            "id": product["id"],
            "name": (product.get("state") or {}).get("name"),
            "heat_on_demand": auto_boost,
            "response": resp,
        }

    async def get_temperature_history(
        self,
        identifier: str,
        start: str | int,
        end: str | int,
        *,
        time_unit: str = "HOURS",
        rate: int = 1,
    ) -> dict[str, Any]:
        """Query averaged temperature history for a heating zone."""
        unit = time_unit.strip().upper()
        if unit not in VALID_HISTORY_TIME_UNITS:
            raise HiveValidationError(
                f"Invalid time_unit {time_unit!r}. Expected one of {sorted(VALID_HISTORY_TIME_UNITS)}."
            )
        if rate <= 0:
            raise HiveValidationError("rate must be a positive integer.")

        start_ms = _parse_iso_to_epoch_ms(start)
        end_ms = _parse_iso_to_epoch_ms(end)
        if end_ms <= start_ms:
            raise HiveValidationError("end must be after start.")

        product, _ = await self.resolve_product(identifier, expected_types=HEATING_TYPES)
        if product.get("type") == "trvcontrol":
            raise HiveValidationError(
                "Hive's temperature history endpoint only supports thermostat heating zones (not TRV zones)."
            )

        url = f"{self.base_url}/history/heating/{quote(product['id'], safe='')}"
        raw = await self._request(
            "GET",
            url,
            params={
                "start": start_ms,
                "end": end_ms,
                "timeUnit": unit,
                "rate": rate,
                "operation": "AVG",
            },
        )
        rows = raw.get("data", []) if isinstance(raw, dict) else []
        points = []
        for row in rows:
            try:
                ts_ms = int(row["date"])
                points.append(
                    {
                        "timestamp_ms": ts_ms,
                        "timestamp_iso": datetime.fromtimestamp(ts_ms / 1000, tz=UTC).isoformat(),
                        "temperature": float(row["temperature"]),
                    }
                )
            except (KeyError, TypeError, ValueError):
                continue
        points.sort(key=lambda r: r["timestamp_ms"])
        return {
            "id": product["id"],
            "name": (product.get("state") or {}).get("name"),
            "time_unit": unit,
            "rate": rate,
            "points_count": len(points),
            "data": points,
        }

    # ------------------------------------------------------------------
    # Hot Water
    # ------------------------------------------------------------------

    def _format_hotwater(
        self,
        product: dict[str, Any],
        devices_by_id: dict[str, dict[str, Any]],
    ) -> dict[str, Any]:
        state = product.get("state") or {}
        props = product.get("props") or {}
        device = self._find_linked_device(product, devices_by_id) or {}
        dev_props = device.get("props") or {}

        boost_val = state.get("boost")
        boost_active = boost_val is not None and boost_val is not False and boost_val != 0
        raw_mode = state.get("mode")
        prev_mode = (props.get("previous") or {}).get("mode")
        effective_mode = prev_mode if raw_mode == "BOOST" and prev_mode else raw_mode
        if effective_mode == "MANUAL":
            effective_mode = "ON"

        return {
            "id": product.get("id"),
            "name": state.get("name") or "Hot Water",
            "type": product.get("type"),
            "online": props.get("online", dev_props.get("online")),
            "mode": effective_mode,
            "raw_mode": raw_mode,
            "status": state.get("status"),
            "boost_active": boost_active,
            "boost_minutes_remaining": boost_val if boost_active else None,
            "model": props.get("model") or dev_props.get("model"),
        }

    async def get_hotwater_status(
        self,
        identifier: str | None = None,
        *,
        snapshot: dict[str, Any] | None = None,
        force_refresh: bool = False,
    ) -> list[dict[str, Any]]:
        """Get status for all hot water zones, or a specific one."""
        if identifier:
            product, snap = await self.resolve_product(
                identifier, expected_types=HOTWATER_TYPES, force_refresh=force_refresh
            )
            return [self._format_hotwater(product, self._index_devices(snap))]

        snap = snapshot or await self.get_all(force_refresh=force_refresh)
        devices_by_id = self._index_devices(snap)
        return [
            self._format_hotwater(p, devices_by_id)
            for p in snap.get("products", [])
            if isinstance(p, dict) and p.get("type") in HOTWATER_TYPES
        ]

    async def set_hotwater_mode(self, identifier: str | None, mode: str) -> dict[str, Any]:
        """Set hot water mode to SCHEDULE, ON (MANUAL), or OFF."""
        upper = mode.strip().upper()
        if upper not in VALID_HOTWATER_MODES:
            raise HiveValidationError(
                f"Invalid hot water mode {mode!r}. Expected one of SCHEDULE, ON, MANUAL, OFF."
            )
        product = await self._resolve_hotwater_or_default(identifier)
        hive_mode = "MANUAL" if upper == "ON" else upper
        resp = await self.set_node_state(product["type"], product["id"], {"mode": hive_mode})
        return {
            "updated": True,
            "id": product["id"],
            "name": (product.get("state") or {}).get("name"),
            "mode": "ON" if hive_mode == "MANUAL" else hive_mode,
            "hive_mode_sent": hive_mode,
            "response": resp,
        }

    async def start_hotwater_boost(
        self,
        identifier: str | None,
        minutes: int,
    ) -> dict[str, Any]:
        """Start hot water boost for ``minutes``."""
        if minutes <= 0:
            raise HiveValidationError("Boost duration minutes must be greater than 0.")
        product = await self._resolve_hotwater_or_default(identifier)
        resp = await self.set_node_state(
            product["type"], product["id"], {"mode": "BOOST", "boost": int(minutes)}
        )
        return {
            "boost_started": True,
            "id": product["id"],
            "name": (product.get("state") or {}).get("name"),
            "minutes": int(minutes),
            "response": resp,
        }

    async def cancel_hotwater_boost(self, identifier: str | None) -> dict[str, Any]:
        """Cancel an active hot water boost and restore its previous mode."""
        product = await self._resolve_hotwater_or_default(identifier, force_refresh=True)
        state = product.get("state") or {}
        props = product.get("props") or {}
        if not state.get("boost"):
            return {
                "boost_cancelled": False,
                "message": "Hot water boost is not currently active.",
                "id": product["id"],
                "name": state.get("name"),
            }
        prev_mode = (props.get("previous") or {}).get("mode") or "SCHEDULE"
        resp = await self.set_node_state(product["type"], product["id"], {"mode": prev_mode})
        return {
            "boost_cancelled": True,
            "id": product["id"],
            "name": state.get("name"),
            "restored_mode": prev_mode,
            "response": resp,
        }

    async def _resolve_hotwater_or_default(
        self,
        identifier: str | None,
        *,
        force_refresh: bool = False,
    ) -> dict[str, Any]:
        if identifier:
            product, _ = await self.resolve_product(
                identifier, expected_types=HOTWATER_TYPES, force_refresh=force_refresh
            )
            return product
        snap = await self.get_all(force_refresh=force_refresh)
        hw_products = [
            p
            for p in snap.get("products", [])
            if isinstance(p, dict) and p.get("type") in HOTWATER_TYPES
        ]
        if not hw_products:
            raise HiveNotFoundError("No Hive hot water product found in this account.")
        if len(hw_products) > 1:
            names = [f"{p.get('state', {}).get('name')} ({p.get('id')})" for p in hw_products]
            raise HiveValidationError(
                f"Multiple hot water zones exist ({', '.join(names)}); please specify an identifier."
            )
        return hw_products[0]

    # ------------------------------------------------------------------
    # Weekly Schedules (Heating, TRVs, Hot Water)
    # ------------------------------------------------------------------

    @staticmethod
    def normalise_schedule(
        schedule: dict[str, Any], value_key: str
    ) -> dict[str, list[dict[str, Any]]]:
        """Validate and normalise a 7-day Hive schedule dict."""
        if not isinstance(schedule, dict):
            raise HiveValidationError(
                "schedule must be a dict keyed by weekday name (monday..sunday)."
            )
        missing = [day for day in WEEKDAYS if day not in schedule]
        unknown = [day for day in schedule if day not in WEEKDAYS]
        if missing or unknown:
            raise HiveValidationError(
                f"schedule must contain exactly {list(WEEKDAYS)}; missing={missing} unknown={unknown}"
            )

        clean: dict[str, list[dict[str, Any]]] = {}
        for day in WEEKDAYS:
            slots = schedule[day]
            if not isinstance(slots, list) or not slots:
                raise HiveValidationError(f"{day}: expected a non-empty list of schedule slots.")
            day_slots: list[dict[str, Any]] = []
            for slot in slots:
                if not isinstance(slot, dict):
                    raise HiveValidationError(f"{day}: each slot must be a dict.")
                start = slot.get("start")
                if (
                    isinstance(start, bool)
                    or not isinstance(start, int)
                    or not (0 <= start < MINUTES_PER_DAY)
                ):
                    raise HiveValidationError(
                        f"{day}: slot 'start' must be an int in 0..1439 (minutes past midnight), got {start!r}."
                    )
                val = slot.get("value")
                if not isinstance(val, dict) or value_key not in val:
                    raise HiveValidationError(
                        f"{day}: slot at {start} must contain value.{value_key!r}."
                    )
                slot_val = val[value_key]
                if value_key == "status":
                    if str(slot_val).upper() not in ("ON", "OFF"):
                        raise HiveValidationError(
                            f"{day}: hot water slot status must be 'ON' or 'OFF', got {slot_val!r}."
                        )
                    slot_val = str(slot_val).upper()
                day_slots.append({"start": start, "value": {value_key: slot_val}})

            day_slots.sort(key=lambda s: s["start"])
            starts = [s["start"] for s in day_slots]
            if len(set(starts)) != len(starts):
                raise HiveValidationError(f"{day}: duplicate slot start times {starts}.")
            clean[day] = day_slots
        return clean

    async def get_schedule(self, identifier: str) -> dict[str, Any]:
        """Get the full 7-day weekly schedule for a heating, TRV, or hot water product."""
        product, _ = await self.resolve_product(
            identifier,
            expected_types=HEATING_TYPES | HOTWATER_TYPES,
            force_refresh=True,
        )
        schedule = (product.get("state") or {}).get("schedule")
        if not isinstance(schedule, dict):
            raise HiveNotFoundError(
                f"Product {(product.get('state') or {}).get('name')} ({product['id']}) has no schedule."
            )
        readable = {
            day: [
                {
                    "start": slot["start"],
                    "time": _minutes_to_hhmm(slot["start"]),
                    "value": dict(slot["value"]),
                }
                for slot in schedule.get(day, [])
            ]
            for day in WEEKDAYS
        }
        return {
            "id": product["id"],
            "name": (product.get("state") or {}).get("name"),
            "type": product["type"],
            "schedule": readable,
        }

    async def set_schedule(
        self,
        identifier: str,
        schedule: dict[str, Any],
    ) -> dict[str, Any]:
        """Validate, post, and read-back verify a full 7-day schedule."""
        product, _ = await self.resolve_product(
            identifier,
            expected_types=HEATING_TYPES | HOTWATER_TYPES,
            force_refresh=True,
        )
        value_key = SCHEDULE_VALUE_KEYS.get(product["type"])
        if not value_key:
            raise HiveValidationError(
                f"Product type {product['type']!r} does not support schedules."
            )

        normalised = self.normalise_schedule(schedule, value_key)
        await self.set_node_state(product["type"], product["id"], {"schedule": normalised})

        # Hive can return 200 even if it rejected the schedule; verify stored state.
        refreshed, _ = await self.resolve_product(
            product["id"], expected_types=HEATING_TYPES | HOTWATER_TYPES, force_refresh=True
        )
        stored_raw = (refreshed.get("state") or {}).get("schedule") or {}
        stored_clean = {
            day: [
                {"start": slot["start"], "value": {value_key: slot["value"][value_key]}}
                for slot in stored_raw.get(day, [])
            ]
            for day in WEEKDAYS
            if day in stored_raw
        }
        verified = stored_clean == normalised
        return {
            "updated": True,
            "verified": verified,
            "id": product["id"],
            "name": (product.get("state") or {}).get("name"),
            "schedule": normalised,
        }

    # ------------------------------------------------------------------
    # Holiday Mode
    # ------------------------------------------------------------------

    async def get_holiday_mode(self) -> dict[str, Any]:
        """Get current or scheduled holiday mode configuration."""
        data = await self._request("GET", f"{self.base_url}/holiday-mode")
        if isinstance(data, dict):
            result = dict(data)
            for key in ("start", "end"):
                if isinstance(result.get(key), (int, float)):
                    result[f"{key}_iso"] = datetime.fromtimestamp(
                        result[key] / 1000, tz=UTC
                    ).isoformat()
            return result
        return {"raw": data}

    async def set_holiday_mode(
        self,
        start: str | int,
        end: str | int,
        temperature: float,
    ) -> dict[str, Any]:
        """Schedule holiday mode (frost-protection temperature across start..end)."""
        start_ms = _parse_iso_to_epoch_ms(start)
        end_ms = _parse_iso_to_epoch_ms(end)
        if end_ms <= start_ms:
            raise HiveValidationError("Holiday mode end time must be after start time.")
        if not (5 <= temperature <= 32):
            raise HiveValidationError("Holiday mode temperature must be between 5 and 32°C.")

        payload = {"start": start_ms, "end": end_ms, "temperature": temperature}
        resp = await self._request("POST", f"{self.base_url}/holiday-mode", json_body=payload)
        self.invalidate_cache()
        return {
            "scheduled": True,
            "start_ms": start_ms,
            "end_ms": end_ms,
            "temperature": temperature,
            "response": resp,
        }

    async def cancel_holiday_mode(self) -> dict[str, Any]:
        """Cancel active or scheduled holiday mode."""
        resp = await self._request("DELETE", f"{self.base_url}/holiday-mode", json_body={})
        self.invalidate_cache()
        return {"cancelled": True, "response": resp}

    # ------------------------------------------------------------------
    # Smart Plugs
    # ------------------------------------------------------------------

    def _format_plug(
        self,
        product: dict[str, Any],
        devices_by_id: dict[str, dict[str, Any]],
    ) -> dict[str, Any]:
        state = product.get("state") or {}
        props = product.get("props") or {}
        device = self._find_linked_device(product, devices_by_id) or {}
        dev_props = device.get("props") or {}
        return {
            "id": product.get("id"),
            "name": state.get("name") or product.get("id"),
            "type": product.get("type"),
            "online": props.get("online", dev_props.get("online")),
            "status": state.get("status"),
            "is_on": state.get("status") == "ON",
            "mode": state.get("mode"),
            "power_consumption_watts": props.get("powerConsumption"),
            "model": props.get("model") or dev_props.get("model"),
        }

    async def get_plugs(
        self,
        identifier: str | None = None,
        *,
        snapshot: dict[str, Any] | None = None,
        force_refresh: bool = False,
    ) -> list[dict[str, Any]]:
        """Get all smart plugs with status and live power consumption (Watts)."""
        if identifier:
            product, snap = await self.resolve_product(
                identifier, expected_types=PLUG_TYPES, force_refresh=force_refresh
            )
            return [self._format_plug(product, self._index_devices(snap))]

        snap = snapshot or await self.get_all(force_refresh=force_refresh)
        devices_by_id = self._index_devices(snap)
        return [
            self._format_plug(p, devices_by_id)
            for p in snap.get("products", [])
            if isinstance(p, dict) and p.get("type") in PLUG_TYPES
        ]

    async def set_plug_state(self, identifier: str, on: bool) -> dict[str, Any]:
        """Turn a Hive Active Plug ON or OFF."""
        product, _ = await self.resolve_product(identifier, expected_types=PLUG_TYPES)
        status = "ON" if on else "OFF"
        resp = await self.set_node_state(product["type"], product["id"], {"status": status})
        return {
            "updated": True,
            "id": product["id"],
            "name": (product.get("state") or {}).get("name"),
            "status": status,
            "response": resp,
        }

    # ------------------------------------------------------------------
    # Lights
    # ------------------------------------------------------------------

    def _format_light(
        self,
        product: dict[str, Any],
        devices_by_id: dict[str, dict[str, Any]],
    ) -> dict[str, Any]:
        state = product.get("state") or {}
        props = product.get("props") or {}
        device = self._find_linked_device(product, devices_by_id) or {}
        dev_props = device.get("props") or {}

        kelvin = state.get("colourTemperature")
        mireds = (
            round(1_000_000 / kelvin) if isinstance(kelvin, (int, float)) and kelvin > 0 else None
        )

        rgb: list[int] | None = None
        hsv: dict[str, Any] | None = None
        if all(k in state for k in ("hue", "saturation", "value")):
            h, s, v = state["hue"], state["saturation"], state["value"]
            hsv = {"hue": h, "saturation": s, "value": v}
            try:
                rgb_f = colorsys.hsv_to_rgb(float(h) / 360.0, float(s) / 100.0, float(v) / 100.0)
                rgb = [round(c * 255) for c in rgb_f]
            except (TypeError, ValueError):
                rgb = None

        return {
            "id": product.get("id"),
            "name": state.get("name") or product.get("id"),
            "type": product.get("type"),
            "online": props.get("online", dev_props.get("online")),
            "status": state.get("status"),
            "is_on": state.get("status") == "ON",
            "brightness_pct": state.get("brightness"),
            "colour_mode": state.get("colourMode"),
            "colour_temperature_kelvin": kelvin,
            "colour_temperature_mireds": mireds,
            "colour_temperature_bounds_kelvin": props.get("colourTemperature"),
            "hsv": hsv,
            "rgb": rgb,
            "model": props.get("model") or dev_props.get("model"),
        }

    async def get_lights(
        self,
        identifier: str | None = None,
        *,
        snapshot: dict[str, Any] | None = None,
        force_refresh: bool = False,
    ) -> list[dict[str, Any]]:
        """Get all Hive lights (warm white, tuneable, colour tuneable)."""
        if identifier:
            product, snap = await self.resolve_product(
                identifier, expected_types=LIGHT_TYPES, force_refresh=force_refresh
            )
            return [self._format_light(product, self._index_devices(snap))]

        snap = snapshot or await self.get_all(force_refresh=force_refresh)
        devices_by_id = self._index_devices(snap)
        return [
            self._format_light(p, devices_by_id)
            for p in snap.get("products", [])
            if isinstance(p, dict) and p.get("type") in LIGHT_TYPES
        ]

    async def set_light_state(
        self,
        identifier: str,
        *,
        on: bool | None = None,
        brightness: int | None = None,
        color_temp_kelvin: int | None = None,
        color_temp_mireds: int | None = None,
        hsv: tuple[int, int, int] | list[int] | None = None,
        rgb: tuple[int, int, int] | list[int] | None = None,
    ) -> dict[str, Any]:
        """Update power state, brightness (1-100%), colour temperature, or HSV/RGB colour."""
        product, _ = await self.resolve_product(identifier, expected_types=LIGHT_TYPES)
        ptype = product["type"]
        payload: dict[str, Any] = {}

        if on is False:
            payload["status"] = "OFF"
        else:
            if on is True or any(
                x is not None for x in (brightness, color_temp_kelvin, color_temp_mireds, hsv, rgb)
            ):
                payload["status"] = "ON"

        if brightness is not None:
            if not (1 <= brightness <= 100):
                raise HiveValidationError("brightness must be between 1 and 100 (percent).")
            payload["brightness"] = int(brightness)

        if color_temp_kelvin is not None and color_temp_mireds is not None:
            raise HiveValidationError(
                "Provide either color_temp_kelvin or color_temp_mireds, not both."
            )

        if color_temp_kelvin is not None or color_temp_mireds is not None:
            if ptype == "warmwhitelight":
                raise HiveValidationError(
                    "Warm white lights do not support colour temperature changes."
                )
            if color_temp_kelvin is not None:
                if not (2000 <= color_temp_kelvin <= 7000):
                    raise HiveValidationError("color_temp_kelvin must be between 2000 and 7000.")
                kelvin = int(color_temp_kelvin)
            else:
                assert color_temp_mireds is not None
                if not (140 <= color_temp_mireds <= 500):
                    raise HiveValidationError("color_temp_mireds must be between 140 and 500.")
                kelvin = round(1_000_000 / color_temp_mireds)
            payload["colourTemperature"] = kelvin
            if ptype == "colourtuneablelight":
                payload["colourMode"] = "WHITE"

        if hsv is not None and rgb is not None:
            raise HiveValidationError("Provide either hsv or rgb, not both.")

        if hsv is not None or rgb is not None:
            if ptype != "colourtuneablelight":
                raise HiveValidationError(f"Light type {ptype!r} does not support RGB/HSV colour.")
            if rgb is not None:
                if len(rgb) != 3 or any(not (0 <= int(c) <= 255) for c in rgb):
                    raise HiveValidationError("rgb must be 3 integers in 0..255.")
                h_f, s_f, v_f = colorsys.rgb_to_hsv(rgb[0] / 255.0, rgb[1] / 255.0, rgb[2] / 255.0)
                h_i, s_i, v_i = round(h_f * 360), round(s_f * 100), round(v_f * 100)
            else:
                assert hsv is not None
                if len(hsv) != 3:
                    raise HiveValidationError(
                        "hsv must be [hue (0-360), saturation (0-100), value (0-100)]."
                    )
                h_i, s_i, v_i = int(hsv[0]), int(hsv[1]), int(hsv[2])
                if not (0 <= h_i <= 360 and 0 <= s_i <= 100 and 0 <= v_i <= 100):
                    raise HiveValidationError(
                        "hsv values out of range: hue 0..360, sat 0..100, val 0..100."
                    )
            payload.update(
                {
                    "colourMode": "COLOUR",
                    "hue": str(h_i),
                    "saturation": str(s_i),
                    "value": str(v_i),
                }
            )

        if not payload:
            raise HiveValidationError("At least one state change must be provided for the light.")

        resp = await self.set_node_state(ptype, product["id"], payload)
        return {
            "updated": True,
            "id": product["id"],
            "name": (product.get("state") or {}).get("name"),
            "payload_sent": payload,
            "response": resp,
        }

    # ------------------------------------------------------------------
    # Sensors, Hubs & Sensor Event History
    # ------------------------------------------------------------------

    async def get_sensors_and_hubs(
        self,
        *,
        snapshot: dict[str, Any] | None = None,
        force_refresh: bool = False,
    ) -> dict[str, list[dict[str, Any]]]:
        """Get all motion sensors, contact sensors, hubs, and Hive Sense audio detectors."""
        snap = snapshot or await self.get_all(force_refresh=force_refresh)
        devices_by_id = self._index_devices(snap)

        sensors: list[dict[str, Any]] = []
        hubs: list[dict[str, Any]] = []

        for product in snap.get("products", []):
            if not isinstance(product, dict):
                continue
            ptype = product.get("type")
            state = product.get("state") or {}
            props = product.get("props") or {}
            device = self._find_linked_device(product, devices_by_id) or {}
            dev_props = device.get("props") or {}

            if ptype == "motionsensor":
                motion = props.get("motion") or {}
                sensors.append(
                    {
                        "id": product.get("id"),
                        "name": state.get("name") or product.get("id"),
                        "type": ptype,
                        "online": props.get("online", dev_props.get("online")),
                        "motion_detected": motion.get("status"),
                        "motion_start": motion.get("start"),
                        "motion_end": motion.get("end"),
                        "temperature": props.get("temperature"),
                        "battery": dev_props.get("battery"),
                    }
                )
            elif ptype == "contactsensor":
                sensors.append(
                    {
                        "id": product.get("id"),
                        "name": state.get("name") or product.get("id"),
                        "type": ptype,
                        "online": props.get("online", dev_props.get("online")),
                        "status": props.get("status"),
                        "is_open": props.get("status") == "OPEN",
                        "battery": dev_props.get("battery"),
                    }
                )
            elif ptype == "sense":
                sense_sensors = props.get("sensors") or {}
                hubs.append(
                    {
                        "id": product.get("id"),
                        "name": state.get("name") or "Hive Sense",
                        "type": ptype,
                        "online": props.get("online", dev_props.get("online")),
                        "smoke_co_active": (sense_sensors.get("SMOKE_CO") or {}).get("active"),
                        "dog_bark_active": (sense_sensors.get("DOG_BARK") or {}).get("active"),
                        "glass_break_active": (sense_sensors.get("GLASS_BREAK") or {}).get(
                            "active"
                        ),
                    }
                )

        for dev in snap.get("devices", []):
            if isinstance(dev, dict) and dev.get("type") == "hub":
                dprops = dev.get("props") or {}
                dstate = dev.get("state") or {}
                hubs.append(
                    {
                        "id": dev.get("id"),
                        "name": dstate.get("name") or "Hive Hub",
                        "type": "hub",
                        "online": dprops.get("online"),
                        "model": dprops.get("model"),
                        "version": dprops.get("version"),
                        "ip_address": dprops.get("ipAddress"),
                    }
                )

        return {"sensors": sensors, "hubs": hubs}

    async def get_sensor_events(
        self,
        identifier: str,
        from_time: str | int,
        to_time: str | int,
    ) -> dict[str, Any]:
        """Fetch event history for a motion or contact sensor."""
        from_ms = _parse_iso_to_epoch_ms(from_time)
        to_ms = _parse_iso_to_epoch_ms(to_time)
        if to_ms <= from_ms:
            raise HiveValidationError("to_time must be after from_time.")

        product, _ = await self.resolve_product(identifier, expected_types=SENSOR_TYPES)
        url = (
            f"{self.base_url}/products/{quote(product['type'], safe='')}/"
            f"{quote(product['id'], safe='')}/events"
        )
        events = await self._request("GET", url, params={"from": from_ms, "to": to_ms})
        return {
            "id": product["id"],
            "name": (product.get("state") or {}).get("name"),
            "type": product["type"],
            "from_ms": from_ms,
            "to_ms": to_ms,
            "events": events,
        }

    # ------------------------------------------------------------------
    # Hive Actions (Automations)
    # ------------------------------------------------------------------

    async def set_action_enabled(self, identifier: str, enabled: bool) -> dict[str, Any]:
        """Enable or disable a Hive Action via PUT /actions/{action_id}."""
        action = await self.resolve_action(identifier)
        updated = dict(action)
        updated["enabled"] = bool(enabled)
        url = f"{self.base_url}/actions/{quote(action['id'], safe='')}"
        resp = await self._request("PUT", url, json_body=updated)
        self.invalidate_cache()
        return {
            "updated": True,
            "id": action["id"],
            "name": action.get("name"),
            "enabled": bool(enabled),
            "response": resp,
        }

    # ------------------------------------------------------------------
    # Hive Weather API
    # ------------------------------------------------------------------

    async def get_weather(
        self,
        *,
        postcode: str | None = None,
        country: str | None = None,
        lat: float | None = None,
        lon: float | None = None,
    ) -> dict[str, Any]:
        """Query Hive's weather service by postcode+country or lat+lon (defaults to user's Hive home)."""
        params: dict[str, Any] = {}
        if lat is not None and lon is not None:
            params["lat"] = lat
            params["lon"] = lon
        elif postcode:
            params["postcode"] = postcode.strip()
            params["country"] = (country or "GB").strip().upper()
        else:
            snap = await self.get_all()
            user = snap.get("user") or {}
            if user.get("postcode"):
                params["postcode"] = str(user["postcode"]).strip()
                params["country"] = str(user.get("countryCode") or "GB").strip().upper()
            elif user.get("latitude") is not None and user.get("longitude") is not None:
                params["lat"] = user["latitude"]
                params["lon"] = user["longitude"]
            else:
                raise HiveValidationError(
                    "Could not infer home location from Hive profile. Provide postcode or lat/lon."
                )

        # Build query with %20 encoding for spaces (matches Hive's weather service expectation).
        query_parts = [f"{quote(str(k))}={quote(str(v), safe='')}" for k, v in params.items()]
        url = f"{self.weather_url}?{'&'.join(query_parts)}"
        data = await self._request("GET", url)
        return {"query": params, "weather": data}
