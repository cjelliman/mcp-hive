"""Custom exceptions for the Hive Home MCP server."""

from __future__ import annotations


class HiveError(Exception):
    """Base exception for all Hive Home errors."""


class HiveConfigError(HiveError):
    """Raised when Hive SSO/configuration metadata cannot be discovered or parsed."""


class HiveAuthError(HiveError):
    """Base authentication error."""


class HiveNotAuthenticatedError(HiveAuthError):
    """Raised when an API call is attempted without valid authentication tokens."""


class HiveInvalidCredentialsError(HiveAuthError):
    """Raised when username or password is rejected by AWS Cognito."""


class HiveInvalid2FACodeError(HiveAuthError):
    """Raised when an SMS 2FA code is rejected by AWS Cognito."""


class HiveDeviceAuthError(HiveAuthError):
    """Raised when remembered-device SRP authentication fails."""


class HiveReauthRequiredError(HiveAuthError):
    """Raised when tokens cannot be refreshed and interactive re-authentication is required."""


class HiveApiError(HiveError):
    """Raised when the Hive Beekeeper or Weather API returns an unexpected error."""

    def __init__(self, message: str, status_code: int | None = None, body: str | None = None):
        super().__init__(message)
        self.status_code = status_code
        self.body = body


class HiveNotFoundError(HiveError):
    """Raised when a requested product, device, or action cannot be found."""


class HiveValidationError(HiveError):
    """Raised when caller-provided parameters fail validation."""
