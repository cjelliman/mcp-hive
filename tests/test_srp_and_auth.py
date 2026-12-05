"""Tests for AWS Cognito SRP crypto, persistent session storage, and HiveAuthManager."""

from __future__ import annotations

import base64
import datetime
import os
import stat
from unittest.mock import MagicMock

import botocore.exceptions
import httpx
import pytest
import respx

from mcp_hive.auth import (
    CHALLENGE_DEVICE_PASSWORD_VERIFIER,
    CHALLENGE_DEVICE_SRP_AUTH,
    CHALLENGE_PASSWORD_VERIFIER,
    CHALLENGE_SMS_MFA,
    SSO_BOOTSTRAP_URL,
    HiveAuthManager,
)
from mcp_hive.exceptions import (
    HiveInvalid2FACodeError,
    HiveInvalidCredentialsError,
    HiveReauthRequiredError,
)
from mcp_hive.session_store import HiveSessionState, SessionStore
from mcp_hive.srp import (
    cognito_timestamp,
    compute_claim_signature,
    compute_srp_hkdf,
    generate_device_verifier,
    generate_srp_ephemeral,
    pad_hex,
)


def test_srp_helpers_and_timestamp():
    small_a, large_a = generate_srp_ephemeral()
    assert small_a > 0
    assert large_a > 0

    assert pad_hex("abc") == "0abc"
    assert pad_hex("80") == "0080"
    assert pad_hex("7f") == "7f"

    dt = datetime.datetime(2026, 12, 5, 9, 8, 7, tzinfo=datetime.UTC)
    ts = cognito_timestamp(dt)
    assert ts == "Sat Dec 5 09:08:07 UTC 2026"

    hkdf = compute_srp_hkdf(
        identity_prefix="abc123",
        username_or_key="user-uuid",
        password="secret",
        server_b_hex="1234abcd5678ef01",
        salt_hex="deadbeef",
        small_a=small_a,
        large_a=large_a,
    )
    assert len(hkdf) == 16

    secret_block = base64.standard_b64encode(b"secret-block").decode("utf-8")
    sig = compute_claim_signature(hkdf, "abc123", "user-uuid", secret_block, ts)
    assert len(base64.standard_b64decode(sig)) == 32

    dev_pass, verifier = generate_device_verifier("grp", "dev-key")
    assert len(dev_pass) > 20
    assert "PasswordVerifier" in verifier
    assert "Salt" in verifier


def test_session_store_atomic_save_and_permissions(tmp_path):
    store_path = tmp_path / "subdir" / "session.json"
    store = SessionStore(store_path)

    state = HiveSessionState(
        username="user@example.com",
        id_token="id-tok-secret",
        access_token="acc-tok-secret",
        refresh_token="ref-tok-secret",
        token_created=datetime.datetime.now(datetime.UTC).isoformat(),
        expires_in=3600,
        device_group_key="grp",
        device_key="eu-west-1_dev1",
        device_password="dev-password",
    )
    store.save(state)
    assert store_path.exists()
    mode = stat.S_IMODE(os.stat(store_path).st_mode)
    assert mode == 0o600

    loaded = store.load()
    assert loaded.username == "user@example.com"
    assert loaded.id_token == "id-tok-secret"
    assert loaded.has_device_credentials is True

    summary = loaded.to_safe_summary()
    assert summary["authenticated"] is True
    assert "id-tok-secret" not in str(summary)
    assert "dev-password" not in str(summary)

    # Refresh threshold checks
    assert loaded.needs_refresh(0.9) is False
    old_created = (
        datetime.datetime.now(datetime.UTC) - datetime.timedelta(seconds=3300)
    ).isoformat()
    loaded.token_created = old_created
    assert loaded.needs_refresh(0.9) is True

    store.clear()
    assert not store_path.exists()


@pytest.mark.parametrize(
    "html",
    [
        "<script>window.HiveSSOPoolId = 'eu-west-1_TESTPOOL'; window.HiveSSOPublicCognitoClientId = 'client123';</script>",
        '<script>window.HiveSSOPoolId = "eu-west-1_TESTPOOL"; window.HiveSSOPublicCognitoClientId = "client123";</script>',
    ],
)
@respx.mock
async def test_discover_sso_config_single_and_double_quotes(tmp_path, html):
    respx.get(SSO_BOOTSTRAP_URL).mock(return_value=httpx.Response(200, text=html))
    auth = HiveAuthManager(SessionStore(tmp_path / "session.json"))
    pool_id, client_id, region = await auth.discover_sso_config(force=True)
    assert pool_id == "eu-west-1_TESTPOOL"
    assert client_id == "client123"
    assert region == "eu-west-1"


async def test_login_sms_2fa_and_auto_device_registration(tmp_path):
    auth = HiveAuthManager(SessionStore(tmp_path / "session.json"))
    auth.state.pool_id = "eu-west-1_TESTPOOL"
    auth.state.client_id = "client123"
    auth.state.region = "eu-west-1"

    mock_cognito = MagicMock()
    mock_cognito.initiate_auth.return_value = {
        "ChallengeName": CHALLENGE_PASSWORD_VERIFIER,
        "ChallengeParameters": {
            "USER_ID_FOR_SRP": "user-uuid-1",
            "SALT": "deadbeef",
            "SRP_B": "1234567890abcdef",
            "SECRET_BLOCK": base64.standard_b64encode(b"block").decode(),
        },
    }
    mock_cognito.respond_to_auth_challenge.side_effect = [
        {
            "ChallengeName": CHALLENGE_SMS_MFA,
            "Session": "mfa-session-token",
            "ChallengeParameters": {"CODE_DELIVERY_DESTINATION": "+44******789"},
        },
        {
            "AuthenticationResult": {
                "IdToken": "id-token-1",
                "AccessToken": "access-token-1",
                "RefreshToken": "refresh-token-1",
                "ExpiresIn": 3600,
                "NewDeviceMetadata": {
                    "DeviceGroupKey": "-grpKey",
                    "DeviceKey": "eu-west-1_dev123",
                },
            }
        },
    ]
    auth._cognito_client = mock_cognito

    res1 = await auth.login("  User@Example.COM ", "my-secret-pass")
    assert res1["status"] == "SMS_MFA_REQUIRED"
    assert res1["code_delivery_destination"] == "+44******789"
    assert auth.has_pending_mfa is True

    # Ensure username was lowercased & trimmed
    init_kwargs = mock_cognito.initiate_auth.call_args.kwargs
    assert init_kwargs["AuthParameters"]["USERNAME"] == "user@example.com"

    res2 = await auth.submit_2fa("123456", register_device=True, device_name="test-mac")
    assert res2["status"] == "AUTHENTICATED"
    assert res2["device_registered_now"] is True
    assert auth.has_pending_mfa is False
    assert auth.state.id_token == "id-token-1"
    assert auth.state.device_key == "eu-west-1_dev123"
    assert auth.state.device_password is not None

    mock_cognito.confirm_device.assert_called_once()
    mock_cognito.update_device_status.assert_called_once_with(
        AccessToken="access-token-1",
        DeviceKey="eu-west-1_dev123",
        DeviceRememberedStatus="remembered",
    )


async def test_login_device_srp_challenge_and_refresh(tmp_path):
    store = SessionStore(tmp_path / "session.json")
    auth = HiveAuthManager(store)
    auth.state.pool_id = "eu-west-1_TESTPOOL"
    auth.state.client_id = "client123"
    auth.state.region = "eu-west-1"
    auth.state.username = "user@example.com"
    auth.state.device_group_key = "-grp"
    auth.state.device_key = "eu-west-1_dev1"
    auth.state.device_password = "saved-device-password"

    mock_cognito = MagicMock()
    mock_cognito.initiate_auth.side_effect = [
        {
            "ChallengeName": CHALLENGE_PASSWORD_VERIFIER,
            "ChallengeParameters": {
                "USER_ID_FOR_SRP": "user-uuid-1",
                "SALT": "deadbeef",
                "SRP_B": "1234567890abcdef",
                "SECRET_BLOCK": base64.standard_b64encode(b"block").decode(),
            },
        },
        # Second initiate_auth call is REFRESH_TOKEN_AUTH
        {
            "AuthenticationResult": {
                "IdToken": "refreshed-id-token",
                "AccessToken": "refreshed-access-token",
                "ExpiresIn": 3600,
            }
        },
    ]
    mock_cognito.respond_to_auth_challenge.side_effect = [
        {"ChallengeName": CHALLENGE_DEVICE_SRP_AUTH, "Session": "dev-sess"},
        {
            "ChallengeName": CHALLENGE_DEVICE_PASSWORD_VERIFIER,
            "ChallengeParameters": {
                "USERNAME": "user-uuid-1",
                "SALT": "cafebabe",
                "SRP_B": "abcdef1234567890",
                "SECRET_BLOCK": base64.standard_b64encode(b"dev-block").decode(),
            },
        },
        {
            "AuthenticationResult": {
                "IdToken": "dev-id-token",
                "AccessToken": "dev-access-token",
                "RefreshToken": "dev-refresh-token",
                "ExpiresIn": 3600,
            }
        },
    ]
    auth._cognito_client = mock_cognito

    res = await auth.login("user@example.com", "pass")
    assert res["status"] == "AUTHENTICATED"
    assert auth.state.id_token == "dev-id-token"

    refreshed = await auth.refresh_tokens(force=True)
    assert refreshed["authenticated"] is True
    assert auth.state.id_token == "refreshed-id-token"
    assert auth.state.refresh_token == "dev-refresh-token"


async def test_auth_error_mappings(tmp_path):
    auth = HiveAuthManager(SessionStore(tmp_path / "session.json"))
    auth.state.pool_id = "eu-west-1_TESTPOOL"
    auth.state.client_id = "client123"
    auth.state.region = "eu-west-1"

    mock_cognito = MagicMock()
    mock_cognito.initiate_auth.side_effect = botocore.exceptions.ClientError(
        {"Error": {"Code": "UserNotFoundException", "Message": "User does not exist"}},
        "InitiateAuth",
    )
    auth._cognito_client = mock_cognito

    with pytest.raises(HiveInvalidCredentialsError):
        await auth.login("nobody@example.com", "wrong")

    # Invalid 2FA code
    auth._pending_mfa = MagicMock(session="s", user_id="u", username="u@example.com")
    mock_cognito.respond_to_auth_challenge.side_effect = botocore.exceptions.ClientError(
        {"Error": {"Code": "CodeMismatchException", "Message": "Invalid code"}},
        "RespondToAuthChallenge",
    )
    with pytest.raises(HiveInvalid2FACodeError):
        await auth.submit_2fa("000000")

    # Invalid refresh token
    auth.state.refresh_token = "expired-refresh"
    mock_cognito.initiate_auth.side_effect = botocore.exceptions.ClientError(
        {"Error": {"Code": "NotAuthorizedException", "Message": "Invalid Refresh Token"}},
        "InitiateAuth",
    )
    with pytest.raises(HiveReauthRequiredError):
        await auth.refresh_tokens(force=True)
