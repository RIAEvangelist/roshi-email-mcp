"""Configuration and unified OS-native TWiN/Roshi storage paths for Roshi's Email MCP.

Storage Standard (`TWiN/Roshi-MCP`):
  - Windows: `%LOCALAPPDATA%\\TWiN\\Roshi-MCP\\email\\` (`state/`, `vault/`, `exports/`, `logs/`, `attachments/`)
  - macOS:   `~/Library/Application Support/TWiN/Roshi-MCP/email/`
  - Linux:   `${XDG_DATA_HOME:-~/.local/share}/TWiN/Roshi-MCP/email/`
  - Shared:  `<root>/shared/` (`auth_preferences.json`, `privacy_patterns.json`)
  - Overridable via `TWIN_ROSHI_HOME` or `ROSHI_EMAIL_HOME`.
"""

from __future__ import annotations

import os
import sys
from pathlib import Path

from . import CANONICAL_HOSTNAME, DEFAULT_DASHBOARD_PORT, DEFAULT_MCP_HTTP_PORT

MS_GRAPH_BASE_URL = os.environ.get("ROSHI_EMAIL_MS_GRAPH_BASE", "https://graph.microsoft.com/v1.0").rstrip("/")


def get_twin_roshi_root() -> Path:
    """Return the unified OS-native TWiN/Roshi-MCP shared storage root."""
    override = os.environ.get("TWIN_ROSHI_HOME", "").strip()
    if override:
        return Path(os.path.expanduser(override)).resolve()
    if sys.platform == "win32":
        local_app = os.environ.get("LOCALAPPDATA") or str(Path.home() / "AppData" / "Local")
        return (Path(local_app) / "TWiN" / "Roshi-MCP").resolve()
    if sys.platform == "darwin":
        return (Path.home() / "Library" / "Application Support" / "TWiN" / "Roshi-MCP").resolve()
    xdg = os.environ.get("XDG_DATA_HOME") or str(Path.home() / ".local" / "share")
    return (Path(xdg) / "TWiN" / "Roshi-MCP").resolve()


def get_shared_dir() -> Path:
    """Return `<TWiN/Roshi-MCP>/shared/` for cross-MCP user preferences."""
    return get_twin_roshi_root() / "shared"


def get_service_root() -> Path:
    """Return the isolated Email service root under `<TWiN/Roshi-MCP>/email/`."""
    override = os.environ.get("ROSHI_EMAIL_HOME", "").strip()
    if override:
        return Path(os.path.expanduser(override)).resolve()
    return get_twin_roshi_root() / "email"


def get_default_config_dir() -> Path:
    override = os.environ.get("ROSHI_EMAIL_CONFIG_DIR", "").strip()
    if override:
        return Path(os.path.expanduser(override)).resolve()
    return get_service_root() / "state"


def get_default_vault_dir() -> Path:
    override = os.environ.get("ROSHI_EMAIL_VAULT_DIR", "").strip()
    if override:
        return Path(os.path.expanduser(override)).resolve()
    return get_service_root() / "vault"


def get_default_exports_dir() -> Path:
    override = os.environ.get("ROSHI_EMAIL_EXPORTS_DIR", "").strip()
    if override:
        return Path(os.path.expanduser(override)).resolve()
    return get_service_root() / "exports"


def get_default_logs_dir() -> Path:
    override = os.environ.get("ROSHI_EMAIL_LOGS_DIR", "").strip()
    if override:
        return Path(os.path.expanduser(override)).resolve()
    return get_service_root() / "logs"


def get_default_attachments_dir() -> Path:
    override = os.environ.get("ROSHI_EMAIL_ATTACHMENTS_DIR", "").strip()
    if override:
        return Path(os.path.expanduser(override)).resolve()
    return get_service_root() / "attachments"


DEFAULT_CONFIG_DIR = get_default_config_dir()
DEFAULT_VAULT_DIR = get_default_vault_dir()
DEFAULT_EXPORTS_DIR = get_default_exports_dir()
DEFAULT_LOGS_DIR = get_default_logs_dir()
DEFAULT_ATTACHMENTS_DIR = get_default_attachments_dir()
DEFAULT_PORT = int(os.environ.get("ROSHI_EMAIL_PORT") or DEFAULT_DASHBOARD_PORT)
DEFAULT_MCP_PORT = int(os.environ.get("ROSHI_EMAIL_MCP_PORT") or DEFAULT_MCP_HTTP_PORT)
DEFAULT_HOSTNAME = CANONICAL_HOSTNAME


def ensure_private_dir(path: Path) -> Path:
    """Create directory if needed and tighten permissions on POSIX (0700)."""
    resolved = Path(path).expanduser().resolve()
    resolved.mkdir(parents=True, exist_ok=True)
    if os.name != "nt":
        try:
            os.chmod(resolved, 0o700)
        except OSError:
            pass
    return resolved


def tighten_file_permissions(path: Path) -> None:
    """Restrict file permissions to owner-only (0600) on POSIX."""
    if os.name != "nt":
        try:
            os.chmod(path, 0o600)
        except OSError:
            pass


def mask_secret(value: str | None) -> str:
    """Return a safe masked preview of a password, app password, or OAuth token."""
    clean = str(value or "").strip()
    if not clean:
        return ""
    if len(clean) <= 8:
        return f"{clean[:2]}...****"
    return f"{clean[:4]}...{clean[-4:]}"
