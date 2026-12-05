"""Persistent local session and remembered-device storage for mcp-hive."""

from __future__ import annotations

import contextlib
import json
import os
import tempfile
from dataclasses import asdict, dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

DEFAULT_SESSION_PATH = Path.home() / ".config" / "mcp-hive" / "session.json"


@dataclass
class HiveSessionState:
    """Serializable authentication tokens and remembered-device credentials.

    Plaintext user passwords are never stored in this structure.
    """

    username: str | None = None
    user_id: str | None = None
    id_token: str | None = None
    access_token: str | None = None
    refresh_token: str | None = None
    token_created: str | None = None  # ISO-8601 UTC timestamp
    expires_in: int = 3600
    device_group_key: str | None = None
    device_key: str | None = None
    device_password: str | None = None
    device_name: str | None = None
    pool_id: str | None = None
    client_id: str | None = None
    region: str | None = None

    @property
    def has_tokens(self) -> bool:
        return bool(self.id_token)

    @property
    def has_device_credentials(self) -> bool:
        return bool(self.device_group_key and self.device_key and self.device_password)

    def token_created_dt(self) -> datetime | None:
        if not self.token_created:
            return None
        try:
            dt = datetime.fromisoformat(self.token_created)
            if dt.tzinfo is None:
                return dt.replace(tzinfo=UTC)
            return dt
        except ValueError:
            return None

    def seconds_until_expiry(self, now: datetime | None = None) -> float | None:
        created = self.token_created_dt()
        if created is None:
            return None
        ref = now or datetime.now(UTC)
        elapsed = (ref - created).total_seconds()
        return self.expires_in - elapsed

    def needs_refresh(self, threshold: float = 0.9, now: datetime | None = None) -> bool:
        """Return True when the token has passed ``threshold`` of its lifetime."""
        created = self.token_created_dt()
        if created is None:
            return False
        ref = now or datetime.now(UTC)
        elapsed = (ref - created).total_seconds()
        return elapsed >= (self.expires_in * threshold)

    def to_safe_summary(self) -> dict[str, Any]:
        """Return a redacted status summary safe for MCP tool outputs."""
        remaining = self.seconds_until_expiry()
        return {
            "authenticated": self.has_tokens,
            "username": self.username,
            "has_id_token": bool(self.id_token),
            "has_access_token": bool(self.access_token),
            "has_refresh_token": bool(self.refresh_token),
            "token_created": self.token_created,
            "expires_in_seconds": self.expires_in if self.id_token else None,
            "seconds_remaining": round(remaining, 1) if remaining is not None else None,
            "device_registered": self.has_device_credentials,
            "device_key": self.device_key,
            "device_name": self.device_name,
            "cognito_region": self.region,
        }


class SessionStore:
    """Atomic, 0600-permission JSON file store for HiveSessionState."""

    def __init__(self, path: str | Path | None = None):
        env_path = os.environ.get("HIVE_SESSION_FILE")
        resolved = path or env_path or DEFAULT_SESSION_PATH
        self.path = Path(resolved).expanduser()

    def load(self) -> HiveSessionState:
        """Load persisted session state, returning an empty state if absent."""
        if not self.path.exists():
            return HiveSessionState()
        try:
            raw = json.loads(self.path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            return HiveSessionState()
        if not isinstance(raw, dict):
            return HiveSessionState()
        known_fields = {f for f in HiveSessionState.__dataclass_fields__}
        filtered = {k: v for k, v in raw.items() if k in known_fields}
        return HiveSessionState(**filtered)

    def save(self, state: HiveSessionState) -> None:
        """Atomically persist session state with owner-only (0600) permissions."""
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with contextlib.suppress(OSError):
            os.chmod(self.path.parent, 0o700)

        payload = json.dumps(asdict(state), indent=2)
        fd, tmp_name = tempfile.mkstemp(
            prefix=".session-", suffix=".tmp", dir=str(self.path.parent)
        )
        try:
            os.fchmod(fd, 0o600)
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                fh.write(payload)
            os.replace(tmp_name, self.path)
            os.chmod(self.path, 0o600)
        except Exception:
            if os.path.exists(tmp_name):
                os.unlink(tmp_name)
            raise

    def clear(self) -> None:
        """Delete the saved session file if it exists."""
        if self.path.exists():
            self.path.unlink()
