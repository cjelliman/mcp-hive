"""AWS Cognito SRP authentication, SMS 2FA, and device registration for Hive Home."""

from __future__ import annotations

import asyncio
import logging
import os
import re
import socket
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

import boto3
import botocore.exceptions
import httpx

from .exceptions import (
    HiveApiError,
    HiveAuthError,
    HiveConfigError,
    HiveDeviceAuthError,
    HiveInvalid2FACodeError,
    HiveInvalidCredentialsError,
    HiveNotAuthenticatedError,
    HiveReauthRequiredError,
)
from .session_store import HiveSessionState, SessionStore
from .srp import (
    cognito_timestamp,
    compute_claim_signature,
    compute_srp_hkdf,
    generate_device_verifier,
    generate_srp_ephemeral,
    long_to_hex,
    pad_hex,
)

_LOGGER = logging.getLogger(__name__)

SSO_BOOTSTRAP_URL = "https://sso.hivehome.com/"
# Hive SSO page embeds config as `window.<key> = '...'` or `window.<key> = "..."`.
_SSO_ASSIGNMENT_RE = re.compile(r"""window\.(\w+)\s*=\s*(["'])(.*?)\2""")

CHALLENGE_PASSWORD_VERIFIER = "PASSWORD_VERIFIER"
CHALLENGE_SMS_MFA = "SMS_MFA"
CHALLENGE_DEVICE_SRP_AUTH = "DEVICE_SRP_AUTH"
CHALLENGE_DEVICE_PASSWORD_VERIFIER = "DEVICE_PASSWORD_VERIFIER"
CHALLENGE_NEW_PASSWORD_REQUIRED = "NEW_PASSWORD_REQUIRED"


@dataclass
class PendingMFAChallenge:
    """In-memory state for an in-flight SMS 2FA challenge."""

    session: str
    user_id: str
    username: str
    challenge_parameters: dict[str, Any]


class HiveAuthManager:
    """Manages Hive Home AWS Cognito SRP auth, 2FA, remembered devices, and token refresh."""

    def __init__(
        self,
        session_store: SessionStore | None = None,
        *,
        sso_url: str = SSO_BOOTSTRAP_URL,
        refresh_threshold: float = 0.9,
        http_timeout: float = 15.0,
    ):
        self.store = session_store or SessionStore()
        self.sso_url = sso_url
        self.refresh_threshold = refresh_threshold
        self.http_timeout = http_timeout

        self.state: HiveSessionState = self.store.load()
        self._cognito_client: Any = None
        self._pending_mfa: PendingMFAChallenge | None = None
        self._refresh_lock = asyncio.Lock()

        # Optional direct token injection via environment variable.
        env_id_token = os.environ.get("HIVE_ID_TOKEN")
        if env_id_token and not self.state.id_token:
            self.state.id_token = env_id_token
            self.state.access_token = os.environ.get("HIVE_ACCESS_TOKEN")
            self.state.refresh_token = os.environ.get("HIVE_REFRESH_TOKEN")

    @property
    def has_pending_mfa(self) -> bool:
        return self._pending_mfa is not None

    async def discover_sso_config(self, force: bool = False) -> tuple[str, str, str]:
        """Discover Cognito Pool ID, Client ID, and AWS region from Hive's SSO bootstrap page."""
        env_pool = os.environ.get("HIVE_COGNITO_POOL_ID")
        env_client = os.environ.get("HIVE_COGNITO_CLIENT_ID")
        if env_pool and env_client and not force:
            region = env_pool.split("_")[0]
            self.state.pool_id = env_pool
            self.state.client_id = env_client
            self.state.region = region
            return env_pool, env_client, region

        if not force and self.state.pool_id and self.state.client_id and self.state.region:
            return self.state.pool_id, self.state.client_id, self.state.region

        try:
            async with httpx.AsyncClient(timeout=self.http_timeout) as client:
                resp = await client.get(self.sso_url)
                resp.raise_for_status()
                html = resp.text
        except httpx.HTTPError as exc:
            raise HiveConfigError(
                f"Failed to fetch Hive SSO config from {self.sso_url}: {exc}"
            ) from exc

        sso_values = {key: value for key, _quote, value in _SSO_ASSIGNMENT_RE.findall(html)}
        pool_id = sso_values.get("HiveSSOPoolId")
        client_id = sso_values.get("HiveSSOPublicCognitoClientId")
        if not pool_id or not client_id or "_" not in pool_id:
            raise HiveConfigError(
                "Could not extract HiveSSOPoolId / HiveSSOPublicCognitoClientId from Hive SSO page."
            )

        region = pool_id.split("_")[0]
        self.state.pool_id = pool_id
        self.state.client_id = client_id
        self.state.region = region
        return pool_id, client_id, region

    async def _get_cognito_client(self) -> Any:
        """Lazily construct the unsigned boto3 Cognito IDP client."""
        pool_id, client_id, region = await self.discover_sso_config()
        if self._cognito_client is None:
            # Public Cognito USER_SRP_AUTH / REFRESH_TOKEN_AUTH do not use IAM credentials,
            # but boto3 requires non-empty placeholder credentials to avoid searching EC2/env.
            self._cognito_client = await asyncio.to_thread(
                boto3.client,
                "cognito-idp",
                region_name=region,
                aws_access_key_id="ACCESS_KEY",
                aws_secret_access_key="SECRET_KEY",
                aws_session_token="SESSION_TOKEN",
            )
        assert pool_id and client_id
        return self._cognito_client

    def _store_auth_result(self, result: dict[str, Any], *, username: str | None = None) -> None:
        """Persist Cognito AuthenticationResult tokens and NewDeviceMetadata."""
        auth = result["AuthenticationResult"]
        if username:
            self.state.username = username.strip().lower()
        if "IdToken" in auth:
            self.state.id_token = auth["IdToken"]
        if "AccessToken" in auth:
            self.state.access_token = auth["AccessToken"]
        if "RefreshToken" in auth:
            self.state.refresh_token = auth["RefreshToken"]
        if "ExpiresIn" in auth:
            self.state.expires_in = int(auth["ExpiresIn"])
        self.state.token_created = datetime.now(UTC).isoformat()

        new_device = auth.get("NewDeviceMetadata")
        if isinstance(new_device, dict):
            if new_device.get("DeviceGroupKey"):
                self.state.device_group_key = new_device["DeviceGroupKey"]
            if new_device.get("DeviceKey"):
                self.state.device_key = new_device["DeviceKey"]

        self.store.save(self.state)

    async def login(
        self,
        username: str | None = None,
        password: str | None = None,
        *,
        auto_register_device: bool = True,
        device_name: str | None = None,
    ) -> dict[str, Any]:
        """Authenticate with Hive via AWS Cognito SRP-6a.

        Returns a status dict with ``status`` equal to ``"AUTHENTICATED"`` or
        ``"SMS_MFA_REQUIRED"``.
        """
        resolved_user = (
            (username or os.environ.get("HIVE_USERNAME") or self.state.username or "")
            .strip()
            .lower()
        )
        resolved_pass = password or os.environ.get("HIVE_PASSWORD") or ""
        if not resolved_user or not resolved_pass:
            raise HiveInvalidCredentialsError(
                "Username and password are required (pass them directly or set HIVE_USERNAME and HIVE_PASSWORD)."
            )

        client = await self._get_cognito_client()
        pool_id = self.state.pool_id
        client_id = self.state.client_id
        assert pool_id and client_id
        pool_suffix = pool_id.split("_", 1)[1]

        # If switching accounts, discard stale device keys from a different account.
        if self.state.username and self.state.username != resolved_user:
            self.state.device_group_key = None
            self.state.device_key = None
            self.state.device_password = None

        small_a, large_a = generate_srp_ephemeral()
        auth_params: dict[str, str] = {
            "USERNAME": resolved_user,
            "SRP_A": long_to_hex(large_a),
        }
        if self.state.device_key:
            auth_params["DEVICE_KEY"] = self.state.device_key

        try:
            init_resp = await asyncio.to_thread(
                client.initiate_auth,
                AuthFlow="USER_SRP_AUTH",
                AuthParameters=auth_params,
                ClientId=client_id,
            )
        except botocore.exceptions.ClientError as exc:
            code = (exc.response or {}).get("Error", {}).get("Code", "")
            msg = (exc.response or {}).get("Error", {}).get("Message", str(exc))
            if code in ("UserNotFoundException", "NotAuthorizedException"):
                raise HiveInvalidCredentialsError(f"Hive login rejected ({code}): {msg}") from exc
            raise HiveApiError(f"Cognito initiate_auth failed ({code}): {msg}") from exc
        except botocore.exceptions.BotoCoreError as exc:
            raise HiveApiError(f"Could not reach AWS Cognito: {exc}") from exc

        result = init_resp
        if result.get("ChallengeName") == CHALLENGE_PASSWORD_VERIFIER:
            params = result["ChallengeParameters"]
            user_id = params["USER_ID_FOR_SRP"]
            self.state.user_id = user_id
            salt_hex = (
                params["SALT"] if isinstance(params["SALT"], str) else pad_hex(params["SALT"])
            )
            timestamp = cognito_timestamp()
            hkdf_key = await asyncio.to_thread(
                compute_srp_hkdf,
                pool_suffix,
                user_id,
                resolved_pass,
                params["SRP_B"],
                salt_hex,
                small_a,
                large_a,
            )
            signature = compute_claim_signature(
                hkdf_key,
                pool_suffix,
                user_id,
                params["SECRET_BLOCK"],
                timestamp,
            )
            challenge_responses: dict[str, str] = {
                "TIMESTAMP": timestamp,
                "USERNAME": user_id,
                "PASSWORD_CLAIM_SECRET_BLOCK": params["SECRET_BLOCK"],
                "PASSWORD_CLAIM_SIGNATURE": signature,
            }
            if self.state.device_key:
                challenge_responses["DEVICE_KEY"] = self.state.device_key

            try:
                result = await asyncio.to_thread(
                    client.respond_to_auth_challenge,
                    ClientId=client_id,
                    ChallengeName=CHALLENGE_PASSWORD_VERIFIER,
                    ChallengeResponses=challenge_responses,
                )
            except botocore.exceptions.ClientError as exc:
                code = (exc.response or {}).get("Error", {}).get("Code", "")
                msg = (exc.response or {}).get("Error", {}).get("Message", str(exc))
                if code == "NotAuthorizedException":
                    raise HiveInvalidCredentialsError(
                        f"Invalid Hive password ({code}): {msg}"
                    ) from exc
                raise HiveApiError(f"Cognito password challenge failed ({code}): {msg}") from exc
            except botocore.exceptions.BotoCoreError as exc:
                raise HiveApiError(f"Could not reach AWS Cognito: {exc}") from exc

        # Handle remembered-device SRP verification challenge if Cognito asks for it.
        if result.get("ChallengeName") == CHALLENGE_DEVICE_SRP_AUTH:
            if not self.state.has_device_credentials:
                raise HiveDeviceAuthError(
                    "Cognito requested DEVICE_SRP_AUTH but no local device credentials are stored."
                )
            result = await self._complete_device_srp_login(
                resolved_user,
                session=result.get("Session"),
            )

        if "AuthenticationResult" in result:
            self._pending_mfa = None
            self._store_auth_result(result, username=resolved_user)
            registered_now = False
            if auto_register_device and result["AuthenticationResult"].get("NewDeviceMetadata"):
                try:
                    await self.register_device(device_name=device_name)
                    registered_now = True
                except HiveApiError as exc:
                    _LOGGER.warning("Automatic device registration failed: %s", exc)
            return {
                "status": "AUTHENTICATED",
                "device_registered_now": registered_now,
                "session": self.state.to_safe_summary(),
            }

        challenge = result.get("ChallengeName")
        if challenge == CHALLENGE_SMS_MFA:
            self._pending_mfa = PendingMFAChallenge(
                session=result["Session"],
                user_id=self.state.user_id or resolved_user,
                username=resolved_user,
                challenge_parameters=result.get("ChallengeParameters", {}),
            )
            delivery = result.get("ChallengeParameters", {}).get("CODE_DELIVERY_DESTINATION")
            return {
                "status": "SMS_MFA_REQUIRED",
                "message": (
                    "Hive sent an SMS verification code. "
                    "Call hive_submit_2fa with the 6-digit code to complete login."
                ),
                "code_delivery_destination": delivery,
            }

        raise HiveAuthError(f"Unsupported Cognito challenge returned by Hive: {challenge!r}")

    async def _complete_device_srp_login(
        self,
        username: str,
        *,
        session: str | None = None,
    ) -> dict[str, Any]:
        """Complete DEVICE_SRP_AUTH -> DEVICE_PASSWORD_VERIFIER challenge."""
        if not self.state.has_device_credentials:
            raise HiveDeviceAuthError("No registered device credentials available.")

        client = await self._get_cognito_client()
        client_id = self.state.client_id
        assert (
            client_id
            and self.state.device_group_key
            and self.state.device_key
            and self.state.device_password
        )

        small_a, large_a = generate_srp_ephemeral()
        try:
            if session:
                step1 = await asyncio.to_thread(
                    client.respond_to_auth_challenge,
                    ClientId=client_id,
                    ChallengeName=CHALLENGE_DEVICE_SRP_AUTH,
                    Session=session,
                    ChallengeResponses={
                        "USERNAME": self.state.user_id or username,
                        "SRP_A": long_to_hex(large_a),
                        "DEVICE_KEY": self.state.device_key,
                    },
                )
            else:
                step1 = await asyncio.to_thread(
                    client.initiate_auth,
                    AuthFlow="CUSTOM_AUTH",
                    ClientId=client_id,
                    AuthParameters={
                        "USERNAME": username,
                        "SRP_A": long_to_hex(large_a),
                        "DEVICE_KEY": self.state.device_key,
                    },
                )
        except botocore.exceptions.ClientError as exc:
            code = (exc.response or {}).get("Error", {}).get("Code", "")
            raise HiveDeviceAuthError(f"Device SRP initiation failed ({code}): {exc}") from exc

        if step1.get("ChallengeName") != CHALLENGE_DEVICE_PASSWORD_VERIFIER:
            return step1

        params = step1["ChallengeParameters"]
        salt_hex = params["SALT"] if isinstance(params["SALT"], str) else pad_hex(params["SALT"])
        timestamp = cognito_timestamp()
        hkdf_key = await asyncio.to_thread(
            compute_srp_hkdf,
            self.state.device_group_key,
            self.state.device_key,
            self.state.device_password,
            params["SRP_B"],
            salt_hex,
            small_a,
            large_a,
        )
        signature = compute_claim_signature(
            hkdf_key,
            self.state.device_group_key,
            self.state.device_key,
            params["SECRET_BLOCK"],
            timestamp,
        )
        try:
            return await asyncio.to_thread(
                client.respond_to_auth_challenge,
                ClientId=client_id,
                ChallengeName=CHALLENGE_DEVICE_PASSWORD_VERIFIER,
                ChallengeResponses={
                    "TIMESTAMP": timestamp,
                    "USERNAME": params["USERNAME"],
                    "PASSWORD_CLAIM_SECRET_BLOCK": params["SECRET_BLOCK"],
                    "PASSWORD_CLAIM_SIGNATURE": signature,
                    "DEVICE_KEY": self.state.device_key,
                },
            )
        except botocore.exceptions.ClientError as exc:
            code = (exc.response or {}).get("Error", {}).get("Code", "")
            raise HiveDeviceAuthError(f"Device password verifier failed ({code}): {exc}") from exc

    async def submit_2fa(
        self,
        code: str,
        *,
        register_device: bool = True,
        device_name: str | None = None,
    ) -> dict[str, Any]:
        """Submit the SMS 2FA code for a pending login challenge."""
        if self._pending_mfa is None:
            raise HiveAuthError("No pending SMS 2FA challenge. Call hive_login first.")

        cleaned_code = code.strip()
        if not cleaned_code:
            raise HiveInvalid2FACodeError("2FA verification code cannot be empty.")

        client = await self._get_cognito_client()
        client_id = self.state.client_id
        assert client_id

        pending = self._pending_mfa
        try:
            result = await asyncio.to_thread(
                client.respond_to_auth_challenge,
                ClientId=client_id,
                ChallengeName=CHALLENGE_SMS_MFA,
                Session=pending.session,
                ChallengeResponses={
                    "SMS_MFA_CODE": cleaned_code,
                    "USERNAME": pending.user_id,
                },
            )
        except botocore.exceptions.ClientError as exc:
            err_code = (exc.response or {}).get("Error", {}).get("Code", "")
            msg = (exc.response or {}).get("Error", {}).get("Message", str(exc))
            if err_code in (
                "CodeMismatchException",
                "NotAuthorizedException",
                "ExpiredCodeException",
            ):
                raise HiveInvalid2FACodeError(f"2FA code rejected ({err_code}): {msg}") from exc
            raise HiveApiError(f"Cognito SMS MFA verification failed ({err_code}): {msg}") from exc
        except botocore.exceptions.BotoCoreError as exc:
            raise HiveApiError(f"Could not reach AWS Cognito: {exc}") from exc

        if "AuthenticationResult" not in result:
            raise HiveAuthError(
                f"Unexpected response after SMS 2FA: {result.get('ChallengeName')!r}"
            )

        self._pending_mfa = None
        self._store_auth_result(result, username=pending.username)

        registered_now = False
        if register_device and self.state.device_group_key and self.state.device_key:
            try:
                await self.register_device(device_name=device_name)
                registered_now = True
            except HiveApiError as exc:
                _LOGGER.warning("Device registration after 2FA failed: %s", exc)

        return {
            "status": "AUTHENTICATED",
            "device_registered_now": registered_now,
            "session": self.state.to_safe_summary(),
        }

    async def register_device(self, device_name: str | None = None) -> dict[str, Any]:
        """Confirm and remember the current Cognito device to avoid repeated 2FA prompts."""
        if not self.state.access_token:
            raise HiveNotAuthenticatedError(
                "Must be authenticated with an AccessToken to register a device."
            )
        if not self.state.device_group_key or not self.state.device_key:
            raise HiveDeviceAuthError(
                "No NewDeviceMetadata (device_group_key / device_key) is available to register."
            )

        client = await self._get_cognito_client()
        resolved_name = (
            device_name or os.environ.get("HIVE_DEVICE_NAME") or f"mcp-hive-{socket.gethostname()}"
        )
        device_password, verifier_config = generate_device_verifier(
            self.state.device_group_key,
            self.state.device_key,
        )

        try:
            await asyncio.to_thread(
                client.confirm_device,
                AccessToken=self.state.access_token,
                DeviceKey=self.state.device_key,
                DeviceName=resolved_name,
                DeviceSecretVerifierConfig=verifier_config,
            )
            await asyncio.to_thread(
                client.update_device_status,
                AccessToken=self.state.access_token,
                DeviceKey=self.state.device_key,
                DeviceRememberedStatus="remembered",
            )
        except botocore.exceptions.ClientError as exc:
            code = (exc.response or {}).get("Error", {}).get("Code", "")
            msg = (exc.response or {}).get("Error", {}).get("Message", str(exc))
            raise HiveApiError(f"Failed to register Cognito device ({code}): {msg}") from exc
        except botocore.exceptions.BotoCoreError as exc:
            raise HiveApiError(f"Could not reach AWS Cognito: {exc}") from exc

        self.state.device_password = device_password
        self.state.device_name = resolved_name
        self.store.save(self.state)
        return {
            "registered": True,
            "device_key": self.state.device_key,
            "device_name": resolved_name,
        }

    async def is_device_registered(self) -> bool:
        """Query Cognito to verify whether the current device is remembered."""
        if not self.state.access_token or not self.state.device_key:
            return False

        client = await self._get_cognito_client()
        try:
            result = await asyncio.to_thread(
                client.get_device,
                AccessToken=self.state.access_token,
                DeviceKey=self.state.device_key,
            )
        except botocore.exceptions.ClientError:
            return False
        except botocore.exceptions.BotoCoreError as exc:
            raise HiveApiError(f"Could not reach AWS Cognito: {exc}") from exc

        attrs = result.get("Device", {}).get("DeviceAttributes", [])
        return any(
            attr.get("Name") == "dev:device_remembered_status" and attr.get("Value") == "remembered"
            for attr in attrs
        )

    async def forget_device(self) -> dict[str, Any]:
        """Forget this device in Cognito and clear stored device credentials."""
        device_key = self.state.device_key
        if self.state.access_token and device_key:
            client = await self._get_cognito_client()
            try:
                await asyncio.to_thread(
                    client.forget_device,
                    AccessToken=self.state.access_token,
                    DeviceKey=device_key,
                )
            except botocore.exceptions.ClientError as exc:
                code = (exc.response or {}).get("Error", {}).get("Code", "")
                if code != "ResourceNotFoundException":
                    raise HiveApiError(f"Failed to forget Cognito device ({code}): {exc}") from exc

        self.state.device_group_key = None
        self.state.device_key = None
        self.state.device_password = None
        self.state.device_name = None
        self.store.save(self.state)
        return {"forgotten": True, "device_key": device_key}

    async def refresh_tokens(self, *, force: bool = False) -> dict[str, Any]:
        """Refresh Cognito tokens proactively (at 90% lifetime) or when forced."""
        if not self.state.refresh_token:
            if force:
                raise HiveReauthRequiredError(
                    "No refresh token available. Please log in again with hive_login."
                )
            return self.state.to_safe_summary()

        if not force and not self.state.needs_refresh(self.refresh_threshold):
            return self.state.to_safe_summary()

        async with self._refresh_lock:
            if not force and not self.state.needs_refresh(self.refresh_threshold):
                return self.state.to_safe_summary()

            client = await self._get_cognito_client()
            client_id = self.state.client_id
            assert client_id

            auth_params: dict[str, str] = {"REFRESH_TOKEN": self.state.refresh_token}
            if self.state.device_key:
                auth_params["DEVICE_KEY"] = self.state.device_key

            try:
                result = await asyncio.to_thread(
                    client.initiate_auth,
                    ClientId=client_id,
                    AuthFlow="REFRESH_TOKEN_AUTH",
                    AuthParameters=auth_params,
                )
            except botocore.exceptions.ClientError as exc:
                code = (exc.response or {}).get("Error", {}).get("Code", "")
                msg = (exc.response or {}).get("Error", {}).get("Message", str(exc))
                # If env credentials are available, try silent re-login via remembered device.
                if os.environ.get("HIVE_USERNAME") and os.environ.get("HIVE_PASSWORD"):
                    login_res = await self.login()
                    if login_res.get("status") == "AUTHENTICATED":
                        return self.state.to_safe_summary()
                raise HiveReauthRequiredError(
                    f"Refresh token rejected by Cognito ({code}): {msg}. Please run hive_login."
                ) from exc
            except botocore.exceptions.BotoCoreError as exc:
                raise HiveApiError(f"Could not reach AWS Cognito to refresh tokens: {exc}") from exc

            if "AuthenticationResult" not in result:
                raise HiveReauthRequiredError(
                    "Cognito refresh did not return AuthenticationResult. Please run hive_login."
                )

            self._store_auth_result(result)
            return self.state.to_safe_summary()

    def set_tokens(
        self,
        id_token: str,
        *,
        access_token: str | None = None,
        refresh_token: str | None = None,
        expires_in: int = 3600,
        username: str | None = None,
    ) -> dict[str, Any]:
        """Directly set session tokens (e.g. imported from an external login)."""
        self.state.id_token = id_token.strip()
        if access_token:
            self.state.access_token = access_token.strip()
        if refresh_token:
            self.state.refresh_token = refresh_token.strip()
        if username:
            self.state.username = username.strip().lower()
        self.state.expires_in = expires_in
        self.state.token_created = datetime.now(UTC).isoformat()
        self.store.save(self.state)
        return self.state.to_safe_summary()

    async def ensure_valid_token(self) -> str:
        """Return a valid Beekeeper Authorization token, refreshing or auto-logging in if needed."""
        if not self.state.has_tokens:
            if os.environ.get("HIVE_USERNAME") and os.environ.get("HIVE_PASSWORD"):
                res = await self.login()
                if res.get("status") == "SMS_MFA_REQUIRED":
                    raise HiveReauthRequiredError(
                        "Hive requires SMS 2FA. Call hive_submit_2fa with the SMS code sent to your phone."
                    )
            else:
                raise HiveNotAuthenticatedError(
                    "Not authenticated with Hive. Call hive_login (or run `mcp-hive login` in your terminal)."
                )

        if self.state.needs_refresh(self.refresh_threshold) and self.state.refresh_token:
            await self.refresh_tokens()

        assert self.state.id_token
        return self.state.id_token

    async def logout(self, *, forget_registered_device: bool = False) -> dict[str, Any]:
        """Clear local session tokens and optionally forget the Cognito device."""
        forgot = False
        if forget_registered_device and self.state.access_token and self.state.device_key:
            try:
                await self.forget_device()
                forgot = True
            except HiveApiError as exc:
                _LOGGER.warning("Could not forget Cognito device during logout: %s", exc)

        self._pending_mfa = None
        self.state = HiveSessionState()
        self.store.clear()
        return {"logged_out": True, "device_forgotten": forgot}
