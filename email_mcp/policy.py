"""CLI-lockable privacy, provider scope, ignore lists, redaction & outbound-mutation safety policy.

Stored strictly outside source repositories under `<TWiN/Roshi-MCP>/email/state/policy.json`.

Security invariants:
  - Outbound mutations (sending emails, replying, moving/deleting messages, marking flags)
    ALWAYS default to `dry_run=True` and require explicit `dry_run=False, confirm=True` — AND
    are completely blocked if `read_only_mode=True`.
  - When locked from the CLI (`roshi-email-cli policy lock`), no AI agent can weaken
    ignore lists, redaction rules, `read_only_mode`, or allowed providers.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from . import SUPPORTED_PROVIDERS
from .config import ensure_private_dir, get_default_config_dir, get_shared_dir, tighten_file_permissions


class PolicyLockedError(PermissionError):
    """Raised when an MCP tool attempts to modify a CLI-locked Email privacy policy."""


class PolicyViolationError(PermissionError):
    """Raised when an operation is blocked by the local Email safety or privacy policy."""


def _load_shared_privacy_patterns() -> list[dict[str, str]]:
    """Load optional cross-MCP user redaction patterns from `<TWiN/Roshi-MCP>/shared/privacy_patterns.json`."""
    path = get_shared_dir() / "privacy_patterns.json"
    if not path.is_file():
        return []
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
        if isinstance(raw, list):
            return [r for r in raw if isinstance(r, dict) and r.get("pattern")]
        if isinstance(raw, dict) and isinstance(raw.get("patterns"), list):
            return [r for r in raw["patterns"] if isinstance(r, dict) and r.get("pattern")]
    except Exception:
        pass
    return []


DEFAULT_REDACTION_PATTERNS: list[dict[str, str]] = [
    {"name": "bearer_token", "pattern": r"(?i)\bBearer\s+[A-Za-z0-9._\-]{20,}\b", "replacement": "Bearer [REDACTED-TOKEN]"},
    {"name": "otp_code", "pattern": r"(?i)\b(?:verification|security|one-time|login|2fa)\s+code(?:\s+is)?[:\s]+(\d{4,8})\b", "replacement": "[REDACTED-2FA-CODE]"},
    {"name": "ssn", "pattern": r"\b\d{3}-\d{2}-\d{4}\b", "replacement": "[REDACTED-SSN]"},
    {"name": "card_number", "pattern": r"\b(?:\d[ -]*?){13,16}\b", "replacement": "[REDACTED-CARD]"},
]


@dataclass
class EmailPolicy:
    locked: bool = False
    read_only_mode: bool = False
    require_dry_run_confirmation: bool = True
    max_batch_mutations: int = 10
    allowed_providers: list[str] = field(default_factory=lambda: list(SUPPORTED_PROVIDERS))
    ignored_accounts: list[str] = field(default_factory=list)
    ignored_senders: list[str] = field(default_factory=list)
    ignored_domains: list[str] = field(default_factory=list)
    ignored_folders: list[str] = field(default_factory=list)
    ignored_threads: list[str] = field(default_factory=list)
    ignored_keywords: list[str] = field(default_factory=list)
    redaction_patterns: list[dict[str, str]] = field(
        default_factory=lambda: [dict(p) for p in DEFAULT_REDACTION_PATTERNS]
    )

    def to_dict(self) -> dict[str, Any]:
        return {
            "locked": bool(self.locked),
            "read_only_mode": bool(self.read_only_mode),
            "require_dry_run_confirmation": bool(self.require_dry_run_confirmation),
            "max_batch_mutations": int(max(1, self.max_batch_mutations)),
            "allowed_providers": [p for p in self.allowed_providers if p in SUPPORTED_PROVIDERS]
            or list(SUPPORTED_PROVIDERS),
            "ignored_accounts": list(self.ignored_accounts),
            "ignored_senders": list(self.ignored_senders),
            "ignored_domains": list(self.ignored_domains),
            "ignored_folders": list(self.ignored_folders),
            "ignored_threads": list(self.ignored_threads),
            "ignored_keywords": list(self.ignored_keywords),
            "redaction_patterns": list(self.redaction_patterns),
        }

    def is_provider_allowed(self, provider: str) -> bool:
        p = str(provider or "").strip().lower()
        if not p:
            return True
        return p in {x.strip().lower() for x in self.allowed_providers}

    def assert_provider_allowed(self, provider: str) -> None:
        if provider and not self.is_provider_allowed(provider):
            raise PolicyViolationError(
                f"Provider {provider!r} is disabled in Roshi's Email MCP privacy policy."
            )

    def is_ignored(
        self,
        *,
        account_id: str = "",
        sender: str = "",
        recipients: str = "",
        folder: str = "",
        thread_id: str = "",
        text: str = "",
    ) -> bool:
        if account_id and account_id.strip().lower() in {a.strip().lower() for a in self.ignored_accounts}:
            return True
        if thread_id and thread_id.strip().lower() in {t.strip().lower() for t in self.ignored_threads}:
            return True
        if folder:
            low_f = folder.strip().lower()
            for pat in self.ignored_folders:
                clean = pat.strip().lower()
                if clean and (clean == low_f or clean in low_f):
                    return True
        addr_blob = f"{sender} {recipients}".strip().lower()
        if addr_blob:
            for pat in self.ignored_senders:
                clean = pat.strip().lower()
                if clean and clean in addr_blob:
                    return True
            for dom in self.ignored_domains:
                clean_dom = dom.strip().lower().lstrip("@")
                if clean_dom and f"@{clean_dom}" in addr_blob:
                    return True
        if text:
            low_t = text.lower()
            for kw in self.ignored_keywords:
                clean = kw.strip().lower()
                if clean and clean in low_t:
                    return True
        return False

    def assert_allowed(
        self,
        *,
        provider: str = "",
        account_id: str = "",
        sender: str = "",
        recipients: str = "",
        folder: str = "",
        thread_id: str = "",
        text: str = "",
    ) -> None:
        if provider:
            self.assert_provider_allowed(provider)
        if self.is_ignored(
            account_id=account_id,
            sender=sender,
            recipients=recipients,
            folder=folder,
            thread_id=thread_id,
            text=text,
        ):
            raise PolicyViolationError(
                "Access blocked by local Roshi Email MCP privacy/ignore policy."
            )

    def assert_mutation_allowed(
        self,
        operation: str,
        *,
        provider: str = "",
        dry_run: bool = True,
        confirm: bool = False,
        account_id: str = "",
        recipients: str = "",
        folder: str = "",
        thread_id: str = "",
        text: str = "",
    ) -> None:
        self.assert_allowed(
            provider=provider,
            account_id=account_id,
            recipients=recipients,
            folder=folder,
            thread_id=thread_id,
            text=text,
        )
        if not dry_run:
            if self.read_only_mode:
                raise PolicyViolationError(
                    f"Mutation {operation!r} blocked: Roshi's Email MCP is currently in read_only_mode."
                )
            if self.require_dry_run_confirmation and not confirm:
                raise PolicyViolationError(
                    f"Mutation {operation!r} requires explicit confirmation (dry_run=False, confirm=True) "
                    "after reviewing a dry_run preview."
                )

    def redact_text(self, text: str) -> str:
        out = str(text or "")
        if not out:
            return out
        patterns = list(self.redaction_patterns) + _load_shared_privacy_patterns()
        for rule in patterns:
            pat = str(rule.get("pattern") or "")
            rep = str(rule.get("replacement") or "[REDACTED]")
            if not pat:
                continue
            try:
                out = re.sub(pat, rep, out)
            except re.error:
                continue
        return out


def policy_path(config_dir: Path | None = None) -> Path:
    base = Path(config_dir or get_default_config_dir()).expanduser().resolve()
    return base / "policy.json"


def load_policy(config_dir: Path | None = None) -> EmailPolicy:
    path = policy_path(config_dir)
    if not path.is_file():
        return EmailPolicy()
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
        if not isinstance(raw, dict):
            return EmailPolicy()
        allowed = [
            str(p).strip().lower()
            for p in raw.get("allowed_providers", list(SUPPORTED_PROVIDERS))
            if str(p).strip().lower() in SUPPORTED_PROVIDERS
        ]
        return EmailPolicy(
            locked=bool(raw.get("locked", False)),
            read_only_mode=bool(raw.get("read_only_mode", False)),
            require_dry_run_confirmation=bool(raw.get("require_dry_run_confirmation", True)),
            max_batch_mutations=int(max(1, raw.get("max_batch_mutations", 10))),
            allowed_providers=allowed or list(SUPPORTED_PROVIDERS),
            ignored_accounts=[str(x) for x in raw.get("ignored_accounts", []) if str(x).strip()],
            ignored_senders=[str(x) for x in raw.get("ignored_senders", []) if str(x).strip()],
            ignored_domains=[str(x) for x in raw.get("ignored_domains", []) if str(x).strip()],
            ignored_folders=[str(x) for x in raw.get("ignored_folders", []) if str(x).strip()],
            ignored_threads=[str(x) for x in raw.get("ignored_threads", []) if str(x).strip()],
            ignored_keywords=[str(x) for x in raw.get("ignored_keywords", []) if str(x).strip()],
            redaction_patterns=(
                [r for r in raw.get("redaction_patterns", []) if isinstance(r, dict) and r.get("pattern")]
                or [dict(p) for p in DEFAULT_REDACTION_PATTERNS]
            ),
        )
    except Exception:
        return EmailPolicy()


def save_policy(policy: EmailPolicy, config_dir: Path | None = None, *, from_cli: bool = False) -> EmailPolicy:
    current = load_policy(config_dir)
    if current.locked and not from_cli:
        raise PolicyLockedError(
            "Email privacy policy is locked via CLI. Unlock it explicitly from `roshi-email-cli policy unlock`."
        )
    path = policy_path(config_dir)
    ensure_private_dir(path.parent)
    data = policy.to_dict()
    tmp = path.with_suffix(".json.tmp")
    tmp.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
    tighten_file_permissions(tmp)
    tmp.replace(path)
    tighten_file_permissions(path)
    return load_policy(config_dir)
