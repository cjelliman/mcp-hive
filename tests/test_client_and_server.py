"""Tests for HiveClient and the MCPServer tools, resources, and prompts."""

from __future__ import annotations

import json
from unittest.mock import AsyncMock

import httpx
import pytest
import respx

from mcp_hive.auth import HiveAuthManager
from mcp_hive.client import BEEKEEPER_BASE_URL, WEATHER_BASE_URL, HiveClient
from mcp_hive.exceptions import HiveNotFoundError, HiveValidationError
from mcp_hive.server import create_server
from mcp_hive.session_store import SessionStore


def _sample_schedule(value_key: str = "target", val=19.5):
    return {
        day: [
            {"start": 390, "value": {value_key: val}},
            {"start": 1320, "value": {value_key: 14.0 if value_key == "target" else "OFF"}},
        ]
        for day in (
            "monday",
            "tuesday",
            "wednesday",
            "thursday",
            "friday",
            "saturday",
            "sunday",
        )
    }


def _sample_all_payload():
    return {
        "user": {
            "id": "user-1",
            "username": "chris@example.com",
            "firstName": "Chris",
            "lastName": "Jelliman",
            "postcode": "SW1A 2AA",
            "countryCode": "GB",
            "timezone": "Europe/London",
            "temperatureUnit": "C",
        },
        "homes": {"homes": [{"id": "home-1", "name": "Main Home"}]},
        "holidayMode": {"active": False, "enabled": False},
        "alerts": [],
        "products": [
            {
                "id": "heat-1",
                "type": "heating",
                "parent": "boiler-1",
                "state": {
                    "name": "Living Room",
                    "mode": "SCHEDULE",
                    "target": 20.5,
                    "boost": None,
                    "autoBoost": "ENABLED",
                    "schedule": _sample_schedule("target", 20.5),
                },
                "props": {
                    "online": True,
                    "temperature": 19.2,
                    "working": True,
                    "model": "SLR1",
                    "autoBoost": {"active": True},
                    "previous": {"mode": "MANUAL", "target": 18.5},
                },
            },
            {
                "id": "trv-prod-1",
                "type": "trvcontrol",
                "parent": "trv-dev-1",
                "state": {
                    "name": "Office Radiator",
                    "mode": "BOOST",
                    "target": 22.0,
                    "boost": 45,
                    "schedule": _sample_schedule("target", 19.0),
                },
                "props": {
                    "online": True,
                    "temperature": 20.1,
                    "working": True,
                    "previous": {"mode": "MANUAL", "target": 18.0},
                },
            },
            {
                "id": "hw-1",
                "type": "hotwater",
                "parent": "boiler-1",
                "state": {
                    "name": "Hot Water",
                    "mode": "SCHEDULE",
                    "status": "OFF",
                    "boost": None,
                    "schedule": _sample_schedule("status", "ON"),
                },
                "props": {
                    "online": True,
                    "model": "SLR2",
                    "previous": {"mode": "SCHEDULE"},
                },
            },
            {
                "id": "plug-1",
                "type": "activeplug",
                "state": {"name": "Desk Plug", "status": "ON", "mode": "MANUAL"},
                "props": {"online": True, "powerConsumption": 42.5, "model": "SLP2"},
            },
            {
                "id": "light-1",
                "type": "colourtuneablelight",
                "state": {
                    "name": "Lounge Lamp",
                    "status": "ON",
                    "brightness": 80,
                    "colourMode": "COLOUR",
                    "colourTemperature": 2700,
                    "hue": 120,
                    "saturation": 100,
                    "value": 100,
                },
                "props": {
                    "online": True,
                    "colourTemperature": {"min": 2700, "max": 6500},
                },
            },
            {
                "id": "motion-1",
                "type": "motionsensor",
                "state": {"name": "Hallway Motion"},
                "props": {
                    "online": True,
                    "temperature": 18.4,
                    "motion": {"status": True, "start": 1700000000000},
                },
            },
            {
                "id": "contact-1",
                "type": "contactsensor",
                "state": {"name": "Front Door"},
                "props": {"online": True, "status": "CLOSED"},
            },
            {
                "id": "sense-1",
                "type": "sense",
                "state": {"name": "Hive Sense"},
                "props": {
                    "online": True,
                    "sensors": {
                        "SMOKE_CO": {"active": False},
                        "DOG_BARK": {"active": False},
                        "GLASS_BREAK": {"active": False},
                    },
                },
            },
        ],
        "devices": [
            {
                "id": "hub-1",
                "type": "hub",
                "state": {"name": "Hive Hub"},
                "props": {"online": True, "model": "HUB320", "version": "1.2.3"},
            },
            {
                "id": "boiler-1",
                "type": "boilermodule",
                "state": {"name": "Receiver"},
                "props": {"online": True, "model": "SLR2"},
            },
            {
                "id": "trv-dev-1",
                "type": "trv",
                "state": {"name": "Office TRV"},
                "props": {"online": True, "battery": 88, "model": "TRV001"},
            },
            {
                "id": "motion-1",
                "type": "motionsensor",
                "state": {"name": "Hallway Motion"},
                "props": {"online": True, "battery": 95},
            },
        ],
        "actions": [
            {
                "id": "act-1",
                "name": "Goodnight",
                "enabled": True,
                "type": "QUICK_ACTION",
            }
        ],
    }


def _make_authenticated_client(tmp_path) -> HiveClient:
    auth = HiveAuthManager(SessionStore(tmp_path / "session.json"))
    auth.set_tokens(
        id_token="test-id-token",
        access_token="test-access-token",
        refresh_token="test-refresh-token",
        username="chris@example.com",
    )
    return HiveClient(auth=auth, cache_ttl_seconds=60.0)


@respx.mock
async def test_overview_and_device_controls(tmp_path):
    hive = _make_authenticated_client(tmp_path)
    payload = _sample_all_payload()

    respx.get(f"{BEEKEEPER_BASE_URL}/nodes/all").mock(
        return_value=httpx.Response(200, json=payload)
    )
    node_post = respx.post(f"{BEEKEEPER_BASE_URL}/nodes/heating/heat-1").mock(
        return_value=httpx.Response(200, json={"ok": True})
    )
    trv_post = respx.post(f"{BEEKEEPER_BASE_URL}/nodes/trvcontrol/trv-prod-1").mock(
        return_value=httpx.Response(200, json={"ok": True})
    )
    hw_post = respx.post(f"{BEEKEEPER_BASE_URL}/nodes/hotwater/hw-1").mock(
        return_value=httpx.Response(200, json={"ok": True})
    )
    plug_post = respx.post(f"{BEEKEEPER_BASE_URL}/nodes/activeplug/plug-1").mock(
        return_value=httpx.Response(200, json={"ok": True})
    )
    light_post = respx.post(f"{BEEKEEPER_BASE_URL}/nodes/colourtuneablelight/light-1").mock(
        return_value=httpx.Response(200, json={"ok": True})
    )

    overview = await hive.get_overview()
    assert overview["user"]["postcode"] == "SW1A 2AA"
    assert len(overview["heating_zones"]) == 2
    assert len(overview["hot_water"]) == 1
    assert overview["plugs"][0]["power_consumption_watts"] == 42.5
    assert overview["lights"][0]["rgb"] == [0, 255, 0]
    assert len(overview["sensors_and_hubs"]["sensors"]) == 2
    assert len(overview["sensors_and_hubs"]["hubs"]) == 2

    # Heating controls by friendly name
    await hive.set_heating_temperature("living room", 21.5)
    assert json.loads(node_post.calls[-1].request.content) == {"target": 21.5}

    await hive.set_heating_mode("Living Room", "manual")
    assert json.loads(node_post.calls[-1].request.content) == {"mode": "MANUAL"}

    await hive.start_heating_boost("Living Room", 60, 22.0)
    assert json.loads(node_post.calls[-1].request.content) == {
        "mode": "BOOST",
        "boost": 60,
        "target": 22.0,
    }

    await hive.set_heat_on_demand("Living Room", False)
    assert json.loads(node_post.calls[-1].request.content) == {"autoBoost": "DISABLED"}

    # Cancel active boost on TRV restores previous MANUAL + target
    cancel_res = await hive.cancel_heating_boost("Office Radiator")
    assert cancel_res["boost_cancelled"] is True
    assert json.loads(trv_post.calls[-1].request.content) == {
        "mode": "MANUAL",
        "target": 18.0,
    }

    # Hot water ON -> MANUAL
    await hive.set_hotwater_mode(None, "ON")
    assert json.loads(hw_post.calls[-1].request.content) == {"mode": "MANUAL"}

    await hive.start_hotwater_boost(None, 30)
    assert json.loads(hw_post.calls[-1].request.content) == {"mode": "BOOST", "boost": 30}

    # Plug control
    await hive.set_plug_state("Desk Plug", False)
    assert json.loads(plug_post.calls[-1].request.content) == {"status": "OFF"}

    # Colour light RGB + brightness
    await hive.set_light_state("Lounge Lamp", brightness=50, rgb=[255, 0, 0])
    assert json.loads(light_post.calls[-1].request.content) == {
        "status": "ON",
        "brightness": 50,
        "colourMode": "COLOUR",
        "hue": "0",
        "saturation": "100",
        "value": "100",
    }

    # Colour light white temp sets colourMode=WHITE
    await hive.set_light_state("Lounge Lamp", color_temp_kelvin=4000)
    assert json.loads(light_post.calls[-1].request.content) == {
        "status": "ON",
        "colourTemperature": 4000,
        "colourMode": "WHITE",
    }

    await hive.aclose()


@respx.mock
async def test_schedule_history_holiday_events_actions_and_weather(tmp_path):
    hive = _make_authenticated_client(tmp_path)
    payload = _sample_all_payload()
    new_sched = _sample_schedule("target", 21.0)

    # First call returns original schedule, post accepts, second call returns updated schedule
    updated_payload = _sample_all_payload()
    updated_payload["products"][0]["state"]["schedule"] = new_sched

    respx.get(f"{BEEKEEPER_BASE_URL}/nodes/all").mock(
        side_effect=[
            httpx.Response(200, json=payload),
            httpx.Response(200, json=updated_payload),
            httpx.Response(200, json=updated_payload),
            httpx.Response(200, json=updated_payload),
            httpx.Response(200, json=updated_payload),
            httpx.Response(200, json=updated_payload),
        ]
    )
    respx.post(f"{BEEKEEPER_BASE_URL}/nodes/heating/heat-1").mock(
        return_value=httpx.Response(200, json={"ok": True})
    )
    sched_res = await hive.set_schedule("Living Room", new_sched)
    assert sched_res["updated"] is True
    assert sched_res["verified"] is True

    # Temperature history
    respx.get(f"{BEEKEEPER_BASE_URL}/history/heating/heat-1").mock(
        return_value=httpx.Response(
            200,
            json={"data": [{"date": "1700000000000", "temperature": 19.5}]},
        )
    )
    hist = await hive.get_temperature_history(
        "Living Room", "2026-12-01T00:00:00Z", "2026-12-02T00:00:00Z"
    )
    assert hist["points_count"] == 1
    assert hist["data"][0]["temperature"] == 19.5

    # TRV temperature history raises validation error
    with pytest.raises(HiveValidationError):
        await hive.get_temperature_history(
            "Office Radiator", "2026-12-01T00:00:00Z", "2026-12-02T00:00:00Z"
        )

    # Holiday mode
    respx.get(f"{BEEKEEPER_BASE_URL}/holiday-mode").mock(
        return_value=httpx.Response(200, json={"active": False, "enabled": False})
    )
    hm_post = respx.post(f"{BEEKEEPER_BASE_URL}/holiday-mode").mock(
        return_value=httpx.Response(200, json={"enabled": True})
    )
    hm_del = respx.delete(f"{BEEKEEPER_BASE_URL}/holiday-mode").mock(
        return_value=httpx.Response(200, json={"enabled": False})
    )
    assert (await hive.get_holiday_mode())["active"] is False
    await hive.set_holiday_mode("2026-12-20T09:00:00Z", "2026-12-27T18:00:00Z", 10.0)
    assert json.loads(hm_post.calls[0].request.content)["temperature"] == 10.0
    await hive.cancel_holiday_mode()
    assert hm_del.called

    # Sensor events
    respx.get(f"{BEEKEEPER_BASE_URL}/products/motionsensor/motion-1/events").mock(
        return_value=httpx.Response(200, json=[{"start": 1700000000000, "end": 1700000060000}])
    )
    ev = await hive.get_sensor_events("Hallway Motion", 1700000000000, 1700003600000)
    assert len(ev["events"]) == 1

    # Hive Action toggle
    act_put = respx.put(f"{BEEKEEPER_BASE_URL}/actions/act-1").mock(
        return_value=httpx.Response(200, json={"id": "act-1", "enabled": False})
    )
    act_res = await hive.set_action_enabled("Goodnight", False)
    assert act_res["enabled"] is False
    assert json.loads(act_put.calls[0].request.content)["enabled"] is False

    # Weather auto-uses user postcode with %20 encoding
    weather_route = respx.get(f"{WEATHER_BASE_URL}?postcode=SW1A%202AA&country=GB").mock(
        return_value=httpx.Response(200, json={"temperature": {"value": 12, "unit": "C"}})
    )
    w = await hive.get_weather()
    assert weather_route.called
    assert w["weather"]["temperature"]["value"] == 12

    # Raw request path validation
    with pytest.raises(HiveValidationError):
        await hive.raw_request("GET", "https://evil.example.com/steal")
    with pytest.raises(HiveValidationError):
        await hive.raw_request("GET", "/../secret")

    with pytest.raises(HiveNotFoundError):
        await hive.resolve_product("Nonexistent Room")

    await hive.aclose()


@respx.mock
async def test_401_triggers_refresh_and_retry(tmp_path):
    hive = _make_authenticated_client(tmp_path)
    hive.auth.refresh_tokens = AsyncMock(  # type: ignore[method-assign]
        side_effect=lambda force=False: setattr(hive.auth.state, "id_token", "fresh-token")
    )

    route = respx.get(f"{BEEKEEPER_BASE_URL}/products").mock(
        side_effect=[
            httpx.Response(401, text="Unauthorized"),
            httpx.Response(200, json=[{"id": "p1"}]),
        ]
    )
    products = await hive.get_products()
    assert products == [{"id": "p1"}]
    assert route.call_count == 2
    assert route.calls[1].request.headers["authorization"] == "fresh-token"
    await hive.aclose()


@respx.mock
async def test_mcp_server_registration_and_tool_calls(tmp_path):
    hive = _make_authenticated_client(tmp_path)
    respx.get(f"{BEEKEEPER_BASE_URL}/nodes/all").mock(
        return_value=httpx.Response(200, json=_sample_all_payload())
    )

    server = create_server(client=hive)

    tools = await server.list_tools()
    tool_names = {t.name for t in tools}
    assert len(tool_names) >= 34
    assert {
        "hive_auth_status",
        "hive_login",
        "hive_submit_2fa",
        "hive_get_overview",
        "hive_get_heating_status",
        "hive_set_heating_temperature",
        "hive_boost_heating",
        "hive_get_schedule",
        "hive_set_schedule",
        "hive_get_hotwater_status",
        "hive_set_holiday_mode",
        "hive_get_plugs",
        "hive_set_light_state",
        "hive_get_sensors_and_hubs",
        "hive_list_actions",
        "hive_get_weather",
        "hive_raw_api_request",
    }.issubset(tool_names)

    resources = await server.list_resources()
    assert len(resources) == 5

    prompts = await server.list_prompts()
    assert {p.name for p in prompts} == {"hive_energy_audit", "hive_leaving_home"}

    # Invoke tools via MCPServer.call_tool
    auth_res = await server.call_tool("hive_auth_status", {})
    assert "chris@example.com" in str(auth_res)

    plugs_res = await server.call_tool("hive_get_plugs", {})
    assert "42.5" in str(plugs_res)

    status_resource = await server.read_resource("hive://status")
    assert "chris@example.com" in str(status_resource)

    prompt_result = await server.get_prompt("hive_energy_audit")
    assert "hive_get_overview" in str(prompt_result)

    await hive.aclose()
