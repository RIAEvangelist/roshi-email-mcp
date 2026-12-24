"""Non-destructive SHA-256 SQLite FTS5 local vault for Roshi's Email MCP.

Stores accounts, folders, threads, messages, attachments, drafts, watch rules,
and immutable audit logs under `<TWiN/Roshi-MCP>/email/vault/email_vault.db`.

Chain-of-Custody Invariants:
  - Never deletes historical vaulted messages if edited or deleted remotely;
    preserves `original_body_text`, `edit_history_json`, `deleted_remotely_at`, and `sha256`.
  - All read/search/export methods enforce `EmailPolicy` ignore lists and redaction rules.
"""

from __future__ import annotations

import csv
import datetime as dt
import hashlib
import json
import re
import sqlite3
import uuid
from pathlib import Path
from typing import Any

from . import SUPPORTED_PROVIDERS
from .config import (
    ensure_private_dir,
    get_default_attachments_dir,
    get_default_exports_dir,
    get_default_vault_dir,
    mask_secret,
)
from .policy import EmailPolicy, load_policy

_SUBJ_PREFIX_RE = re.compile(r"^(?:\s*(?:re|fwd?|aw|sv|vs)\s*(?:\[\d+\])?:\s*)+", re.IGNORECASE)


def _utc_now() -> str:
    return dt.datetime.now(dt.timezone.utc).isoformat()


def _sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def normalize_subject(subject: str) -> str:
    cleaned = _SUBJ_PREFIX_RE.sub("", (subject or "").strip()).strip()
    return cleaned or "(no subject)"


class EmailVault:
    """SQLite FTS5 vault spanning IMAP/SMTP, Proton Bridge, Microsoft 365 Graph, and offline archives."""

    def __init__(
        self,
        db_path: Path | None = None,
        *,
        config_dir: Path | None = None,
        attachments_dir: Path | None = None,
    ) -> None:
        vault_dir = ensure_private_dir(db_path.parent if db_path else get_default_vault_dir())
        self.db_path = (db_path or (vault_dir / "email_vault.db")).resolve()
        self.config_dir = config_dir
        self.attachments_dir = ensure_private_dir(attachments_dir or get_default_attachments_dir())
        self._init_schema()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.db_path), timeout=15.0)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute("PRAGMA foreign_keys=ON;")
        return conn

    def _init_schema(self) -> None:
        with self._connect() as conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS accounts (
                    account_id TEXT PRIMARY KEY,
                    provider TEXT NOT NULL,
                    email_address TEXT DEFAULT '',
                    display_name TEXT DEFAULT '',
                    imap_host TEXT DEFAULT '',
                    imap_port INTEGER DEFAULT 0,
                    imap_security TEXT DEFAULT 'ssl',
                    smtp_host TEXT DEFAULT '',
                    smtp_port INTEGER DEFAULT 0,
                    smtp_security TEXT DEFAULT 'ssl',
                    graph_tenant_id TEXT DEFAULT '',
                    graph_client_id TEXT DEFAULT '',
                    auth_mode TEXT DEFAULT 'password',
                    token_configured INTEGER DEFAULT 0,
                    secret_preview TEXT DEFAULT '',
                    status TEXT DEFAULT 'configured',
                    last_synced_at TEXT DEFAULT '',
                    metadata_json TEXT DEFAULT '{}',
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS folders (
                    folder_id TEXT PRIMARY KEY,
                    account_id TEXT NOT NULL,
                    name TEXT NOT NULL,
                    full_path TEXT NOT NULL,
                    delimiter TEXT DEFAULT '/',
                    role TEXT DEFAULT 'custom',
                    total_count INTEGER DEFAULT 0,
                    unread_count INTEGER DEFAULT 0,
                    uidvalidity TEXT DEFAULT '',
                    last_uid INTEGER DEFAULT 0,
                    metadata_json TEXT DEFAULT '{}',
                    updated_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS threads (
                    thread_id TEXT PRIMARY KEY,
                    account_id TEXT DEFAULT '',
                    subject_norm TEXT DEFAULT '',
                    participants_json TEXT DEFAULT '[]',
                    folder_names_json TEXT DEFAULT '[]',
                    message_count INTEGER DEFAULT 0,
                    unread_count INTEGER DEFAULT 0,
                    last_message_at TEXT DEFAULT '',
                    last_snippet TEXT DEFAULT '',
                    has_attachments INTEGER DEFAULT 0,
                    metadata_json TEXT DEFAULT '{}',
                    updated_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS messages (
                    message_id TEXT PRIMARY KEY,
                    account_id TEXT NOT NULL,
                    provider TEXT NOT NULL,
                    folder_id TEXT DEFAULT '',
                    folder_name TEXT DEFAULT 'INBOX',
                    thread_id TEXT NOT NULL,
                    rfc_message_id TEXT DEFAULT '',
                    in_reply_to TEXT DEFAULT '',
                    references_json TEXT DEFAULT '[]',
                    uid TEXT DEFAULT '',
                    graph_id TEXT DEFAULT '',
                    subject TEXT DEFAULT '',
                    sender_name TEXT DEFAULT '',
                    sender_email TEXT DEFAULT '',
                    to_json TEXT DEFAULT '[]',
                    cc_json TEXT DEFAULT '[]',
                    bcc_json TEXT DEFAULT '[]',
                    reply_to TEXT DEFAULT '',
                    direction TEXT DEFAULT 'inbound',
                    body_text TEXT DEFAULT '',
                    body_html TEXT DEFAULT '',
                    original_body_text TEXT DEFAULT '',
                    edit_history_json TEXT DEFAULT '[]',
                    flags_json TEXT DEFAULT '[]',
                    is_read INTEGER DEFAULT 0,
                    is_starred INTEGER DEFAULT 0,
                    has_attachments INTEGER DEFAULT 0,
                    attachments_json TEXT DEFAULT '[]',
                    sent_at TEXT DEFAULT '',
                    received_at TEXT DEFAULT '',
                    deleted_remotely_at TEXT DEFAULT '',
                    source TEXT DEFAULT 'live_sync',
                    raw_size_bytes INTEGER DEFAULT 0,
                    sha256 TEXT NOT NULL,
                    raw_headers_json TEXT DEFAULT '{}',
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS attachments (
                    attachment_id TEXT PRIMARY KEY,
                    message_id TEXT NOT NULL,
                    account_id TEXT DEFAULT '',
                    filename TEXT DEFAULT '',
                    content_type TEXT DEFAULT 'application/octet-stream',
                    size_bytes INTEGER DEFAULT 0,
                    content_id TEXT DEFAULT '',
                    is_inline INTEGER DEFAULT 0,
                    local_path TEXT DEFAULT '',
                    sha256 TEXT NOT NULL,
                    created_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS drafts (
                    draft_id TEXT PRIMARY KEY,
                    account_id TEXT DEFAULT '',
                    mode TEXT DEFAULT 'send',
                    reply_to_message_id TEXT DEFAULT '',
                    thread_id TEXT DEFAULT '',
                    to_json TEXT DEFAULT '[]',
                    cc_json TEXT DEFAULT '[]',
                    bcc_json TEXT DEFAULT '[]',
                    subject TEXT DEFAULT '',
                    body_text TEXT DEFAULT '',
                    body_html TEXT DEFAULT '',
                    attachment_paths_json TEXT DEFAULT '[]',
                    scheduled_for TEXT DEFAULT '',
                    status TEXT DEFAULT 'draft',
                    last_preview_at TEXT DEFAULT '',
                    sent_external_id TEXT DEFAULT '',
                    metadata_json TEXT DEFAULT '{}',
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS watch_rules (
                    rule_id TEXT PRIMARY KEY,
                    name TEXT NOT NULL,
                    account_id TEXT DEFAULT '',
                    folder_filter TEXT DEFAULT '',
                    sender_filter TEXT DEFAULT '',
                    domain_filter TEXT DEFAULT '',
                    keyword TEXT DEFAULT '',
                    has_attachments_only INTEGER DEFAULT 0,
                    action TEXT DEFAULT 'notify_agent_board',
                    enabled INTEGER DEFAULT 1,
                    hits_count INTEGER DEFAULT 0,
                    last_hit_at TEXT DEFAULT '',
                    created_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS audit_log (
                    audit_id TEXT PRIMARY KEY,
                    action TEXT NOT NULL,
                    provider TEXT DEFAULT '',
                    account_id TEXT DEFAULT '',
                    dry_run INTEGER DEFAULT 1,
                    status TEXT DEFAULT 'ok',
                    summary TEXT DEFAULT '',
                    sha256 TEXT DEFAULT '',
                    details_json TEXT DEFAULT '{}',
                    created_at TEXT NOT NULL
                );

                CREATE VIRTUAL TABLE IF NOT EXISTS vault_fts USING fts5(
                    item_type,
                    item_id UNINDEXED,
                    provider,
                    account_id UNINDEXED,
                    folder,
                    sender,
                    recipients,
                    subject,
                    body,
                    timestamp UNINDEXED
                );

                CREATE INDEX IF NOT EXISTS idx_folders_acct ON folders(account_id, name);
                CREATE INDEX IF NOT EXISTS idx_threads_acct ON threads(account_id, last_message_at DESC);
                CREATE INDEX IF NOT EXISTS idx_messages_thread ON messages(thread_id, received_at DESC);
                CREATE INDEX IF NOT EXISTS idx_messages_acct_folder ON messages(account_id, folder_name, received_at DESC);
                CREATE INDEX IF NOT EXISTS idx_messages_rfc ON messages(rfc_message_id);
                CREATE INDEX IF NOT EXISTS idx_attachments_msg ON attachments(message_id);
                """
            )

    def _policy(self, policy: EmailPolicy | None = None) -> EmailPolicy:
        return policy if policy is not None else load_policy(self.config_dir)

    def _upsert_fts(
        self,
        conn: sqlite3.Connection,
        *,
        item_type: str,
        item_id: str,
        provider: str,
        account_id: str,
        folder: str,
        sender: str,
        recipients: str,
        subject: str,
        body: str,
        timestamp: str,
    ) -> None:
        conn.execute("DELETE FROM vault_fts WHERE item_type = ? AND item_id = ?", (item_type, item_id))
        conn.execute(
            """
            INSERT INTO vault_fts (item_type, item_id, provider, account_id, folder, sender, recipients, subject, body, timestamp)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (item_type, item_id, provider, account_id, folder, sender, recipients, subject, body, timestamp),
        )

    # ── Accounts ─────────────────────────────────────────────────────────────

    def upsert_account(
        self,
        *,
        provider: str,
        account_id: str | None = None,
        email_address: str = "",
        display_name: str = "",
        imap_host: str = "",
        imap_port: int = 0,
        imap_security: str = "ssl",
        smtp_host: str = "",
        smtp_port: int = 0,
        smtp_security: str = "ssl",
        graph_tenant_id: str = "",
        graph_client_id: str = "",
        auth_mode: str = "password",
        token_configured: bool | None = None,
        secret_preview: str | None = None,
        status: str = "configured",
        metadata: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        prov = provider.strip().lower()
        if prov not in SUPPORTED_PROVIDERS:
            raise ValueError(f"Unsupported email provider {provider!r}. Expected one of {SUPPORTED_PROVIDERS}.")
        now = _utc_now()
        slug = (email_address or display_name or "default").strip().lower().replace("@", "_at_").replace(" ", "_")
        aid = (account_id or f"{prov}:{slug}").strip()
        with self._connect() as conn:
            existing = conn.execute("SELECT * FROM accounts WHERE account_id = ?", (aid,)).fetchone()
            if existing:
                meta_merged = json.loads(existing["metadata_json"] or "{}")
                if metadata:
                    meta_merged.update(metadata)
                tok_cfg = existing["token_configured"] if token_configured is None else (1 if token_configured else 0)
                sec_prev = existing["secret_preview"] if secret_preview is None else mask_secret(secret_preview)
                conn.execute(
                    """
                    UPDATE accounts
                    SET email_address=?, display_name=?, imap_host=?, imap_port=?, imap_security=?,
                        smtp_host=?, smtp_port=?, smtp_security=?, graph_tenant_id=?, graph_client_id=?,
                        auth_mode=?, token_configured=?, secret_preview=?, status=?, metadata_json=?, updated_at=?
                    WHERE account_id=?
                    """,
                    (
                        email_address or existing["email_address"],
                        display_name or existing["display_name"],
                        imap_host or existing["imap_host"],
                        int(imap_port) if imap_port else existing["imap_port"],
                        imap_security or existing["imap_security"],
                        smtp_host or existing["smtp_host"],
                        int(smtp_port) if smtp_port else existing["smtp_port"],
                        smtp_security or existing["smtp_security"],
                        graph_tenant_id or existing["graph_tenant_id"],
                        graph_client_id or existing["graph_client_id"],
                        auth_mode or existing["auth_mode"],
                        tok_cfg,
                        sec_prev,
                        status or existing["status"],
                        json.dumps(meta_merged),
                        now,
                        aid,
                    ),
                )
            else:
                conn.execute(
                    """
                    INSERT INTO accounts (
                        account_id, provider, email_address, display_name,
                        imap_host, imap_port, imap_security, smtp_host, smtp_port, smtp_security,
                        graph_tenant_id, graph_client_id, auth_mode, token_configured, secret_preview,
                        status, metadata_json, created_at, updated_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        aid,
                        prov,
                        email_address,
                        display_name or email_address or prov,
                        imap_host,
                        int(imap_port or 0),
                        imap_security,
                        smtp_host,
                        int(smtp_port or 0),
                        smtp_security,
                        graph_tenant_id,
                        graph_client_id,
                        auth_mode,
                        1 if token_configured else 0,
                        mask_secret(secret_preview) if secret_preview else "",
                        status,
                        json.dumps(metadata or {}),
                        now,
                        now,
                    ),
                )
            row = conn.execute("SELECT * FROM accounts WHERE account_id = ?", (aid,)).fetchone()
        return self._account_row(row)

    def get_account(self, account_id: str) -> dict[str, Any] | None:
        with self._connect() as conn:
            row = conn.execute("SELECT * FROM accounts WHERE account_id = ?", (account_id,)).fetchone()
        return self._account_row(row) if row else None

    def mark_account_synced(self, account_id: str) -> None:
        now = _utc_now()
        with self._connect() as conn:
            conn.execute("UPDATE accounts SET last_synced_at = ?, updated_at = ? WHERE account_id = ?", (now, now, account_id))

    def list_accounts(self, *, provider: str | None = None, policy: EmailPolicy | None = None) -> list[dict[str, Any]]:
        pol = self._policy(policy)
        sql = "SELECT * FROM accounts"
        params: list[Any] = []
        if provider:
            sql += " WHERE provider = ?"
            params.append(provider.strip().lower())
        sql += " ORDER BY updated_at DESC"
        with self._connect() as conn:
            rows = conn.execute(sql, params).fetchall()
        out: list[dict[str, Any]] = []
        for r in rows:
            if not pol.is_provider_allowed(r["provider"]):
                continue
            if pol.is_ignored(account_id=r["account_id"], sender=r["email_address"]):
                continue
            out.append(self._account_row(r))
        return out

    def remove_account(self, account_id: str) -> bool:
        with self._connect() as conn:
            cur = conn.execute("DELETE FROM accounts WHERE account_id = ?", (account_id,))
            return cur.rowcount > 0

    def _account_row(self, r: sqlite3.Row) -> dict[str, Any]:
        return {
            "account_id": r["account_id"],
            "provider": r["provider"],
            "email_address": r["email_address"],
            "display_name": r["display_name"],
            "imap_host": r["imap_host"],
            "imap_port": int(r["imap_port"] or 0),
            "imap_security": r["imap_security"],
            "smtp_host": r["smtp_host"],
            "smtp_port": int(r["smtp_port"] or 0),
            "smtp_security": r["smtp_security"],
            "graph_tenant_id": r["graph_tenant_id"],
            "graph_client_id": r["graph_client_id"],
            "auth_mode": r["auth_mode"],
            "token_configured": bool(r["token_configured"]),
            "secret_preview": r["secret_preview"],
            "status": r["status"],
            "last_synced_at": r["last_synced_at"],
            "metadata": json.loads(r["metadata_json"] or "{}"),
            "created_at": r["created_at"],
            "updated_at": r["updated_at"],
        }

    # ── Folders ──────────────────────────────────────────────────────────────

    def upsert_folder(
        self,
        *,
        account_id: str,
        name: str,
        full_path: str | None = None,
        delimiter: str = "/",
        role: str = "custom",
        total_count: int = 0,
        unread_count: int = 0,
        uidvalidity: str = "",
        last_uid: int = 0,
        folder_id: str | None = None,
        metadata: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        fpath = (full_path or name).strip()
        fid = folder_id or f"{account_id}::folder::{fpath}"
        now = _utc_now()
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO folders (
                    folder_id, account_id, name, full_path, delimiter, role,
                    total_count, unread_count, uidvalidity, last_uid, metadata_json, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(folder_id) DO UPDATE SET
                    name=excluded.name, delimiter=excluded.delimiter, role=excluded.role,
                    total_count=CASE WHEN excluded.total_count > 0 THEN excluded.total_count ELSE folders.total_count END,
                    unread_count=excluded.unread_count,
                    uidvalidity=CASE WHEN excluded.uidvalidity != '' THEN excluded.uidvalidity ELSE folders.uidvalidity END,
                    last_uid=CASE WHEN excluded.last_uid > folders.last_uid THEN excluded.last_uid ELSE folders.last_uid END,
                    metadata_json=excluded.metadata_json, updated_at=excluded.updated_at
                """,
                (
                    fid,
                    account_id,
                    name.strip(),
                    fpath,
                    delimiter,
                    role,
                    int(total_count or 0),
                    int(unread_count or 0),
                    uidvalidity,
                    int(last_uid or 0),
                    json.dumps(metadata or {}),
                    now,
                ),
            )
            row = conn.execute("SELECT * FROM folders WHERE folder_id = ?", (fid,)).fetchone()
        return self._folder_row(row)

    def list_folders(self, *, account_id: str | None = None, policy: EmailPolicy | None = None) -> list[dict[str, Any]]:
        pol = self._policy(policy)
        sql = "SELECT * FROM folders"
        params: list[Any] = []
        if account_id:
            sql += " WHERE account_id = ?"
            params.append(account_id)
        sql += " ORDER BY name ASC"
        with self._connect() as conn:
            rows = conn.execute(sql, params).fetchall()
        out: list[dict[str, Any]] = []
        for r in rows:
            if pol.is_ignored(account_id=r["account_id"], folder=r["full_path"]):
                continue
            out.append(self._folder_row(r))
        return out

    def _folder_row(self, r: sqlite3.Row) -> dict[str, Any]:
        return {
            "folder_id": r["folder_id"],
            "account_id": r["account_id"],
            "name": r["name"],
            "full_path": r["full_path"],
            "delimiter": r["delimiter"],
            "role": r["role"],
            "total_count": int(r["total_count"] or 0),
            "unread_count": int(r["unread_count"] or 0),
            "uidvalidity": r["uidvalidity"],
            "last_uid": int(r["last_uid"] or 0),
            "metadata": json.loads(r["metadata_json"] or "{}"),
            "updated_at": r["updated_at"],
        }

    # ── Messages, Threads & Attachments ───────────────────────────────────────

    def save_attachment_bytes(
        self,
        *,
        message_id: str,
        account_id: str,
        filename: str,
        data: bytes,
        content_type: str = "application/octet-stream",
        content_id: str = "",
        is_inline: bool = False,
    ) -> dict[str, Any]:
        digest = _sha256_bytes(data)
        safe_name = re.sub(r"[^a-zA-Z0-9._-]+", "_", Path(filename or "attachment.bin").name).strip("._") or "attachment.bin"
        dest_dir = ensure_private_dir(self.attachments_dir / digest[:2])
        dest_path = (dest_dir / f"{digest[:16]}_{safe_name}").resolve()
        if not dest_path.exists():
            dest_path.write_bytes(data)
        aid = f"att_{_sha256_text(f'{message_id}|{safe_name}|{digest}')[:16]}"
        now = _utc_now()
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO attachments (
                    attachment_id, message_id, account_id, filename, content_type,
                    size_bytes, content_id, is_inline, local_path, sha256, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(attachment_id) DO UPDATE SET
                    local_path=excluded.local_path, size_bytes=excluded.size_bytes
                """,
                (
                    aid,
                    message_id,
                    account_id,
                    safe_name,
                    content_type,
                    len(data),
                    content_id,
                    1 if is_inline else 0,
                    str(dest_path),
                    digest,
                    now,
                ),
            )
        return {
            "attachment_id": aid,
            "message_id": message_id,
            "filename": safe_name,
            "content_type": content_type,
            "size_bytes": len(data),
            "content_id": content_id,
            "is_inline": is_inline,
            "local_path": str(dest_path),
            "sha256": digest,
        }

    def _resolve_thread_id(
        self,
        conn: sqlite3.Connection,
        *,
        account_id: str,
        subject: str,
        rfc_message_id: str,
        in_reply_to: str,
        references: list[str],
        explicit_thread_id: str = "",
    ) -> str:
        if explicit_thread_id:
            return explicit_thread_id
        for ref_id in ([in_reply_to] + list(references)):
            clean_ref = (ref_id or "").strip()
            if not clean_ref:
                continue
            row = conn.execute(
                "SELECT thread_id FROM messages WHERE rfc_message_id = ? LIMIT 1",
                (clean_ref,),
            ).fetchone()
            if row and row["thread_id"]:
                return str(row["thread_id"])
        norm = normalize_subject(subject)
        seed = f"{account_id}|{norm.lower()}" if norm != "(no subject)" else f"{account_id}|{rfc_message_id or uuid.uuid4().hex}"
        return f"thr_{_sha256_text(seed)[:16]}"

    def upsert_message(
        self,
        *,
        account_id: str,
        provider: str,
        subject: str = "",
        sender_name: str = "",
        sender_email: str = "",
        to_addrs: list[str] | None = None,
        cc_addrs: list[str] | None = None,
        bcc_addrs: list[str] | None = None,
        reply_to: str = "",
        folder_name: str = "INBOX",
        folder_id: str = "",
        thread_id: str = "",
        rfc_message_id: str = "",
        in_reply_to: str = "",
        references: list[str] | None = None,
        uid: str = "",
        graph_id: str = "",
        direction: str = "inbound",
        body_text: str = "",
        body_html: str = "",
        flags: list[str] | None = None,
        is_read: bool = False,
        is_starred: bool = False,
        attachments_meta: list[dict[str, Any]] | None = None,
        attachment_blobs: list[dict[str, Any]] | None = None,
        sent_at: str = "",
        received_at: str = "",
        source: str = "live_sync",
        raw_size_bytes: int = 0,
        raw_headers: dict[str, Any] | None = None,
        raw_sha256: str = "",
    ) -> dict[str, Any]:
        prov = provider.strip().lower()
        ts = received_at or sent_at or _utc_now()
        now = _utc_now()
        refs = [str(x).strip() for x in (references or []) if str(x).strip()]
        to_list = [str(x).strip() for x in (to_addrs or []) if str(x).strip()]
        cc_list = [str(x).strip() for x in (cc_addrs or []) if str(x).strip()]
        bcc_list = [str(x).strip() for x in (bcc_addrs or []) if str(x).strip()]

        dedup_key = rfc_message_id.strip() or graph_id.strip() or (f"{uid}:{folder_name}" if uid else "")
        mid_seed = f"{account_id}|{dedup_key}" if dedup_key else f"{account_id}|{sender_email}|{ts}|{subject}|{body_text[:256]}"
        mid = f"msg_{_sha256_text(mid_seed)[:24]}"
        digest = raw_sha256 or _sha256_text(f"{mid}|{rfc_message_id}|{sender_email}|{ts}|{subject}|{body_text}")

        saved_atts: list[dict[str, Any]] = list(attachments_meta or [])
        for blob in (attachment_blobs or []):
            saved = self.save_attachment_bytes(
                message_id=mid,
                account_id=account_id,
                filename=str(blob.get("filename") or "attachment.bin"),
                data=bytes(blob.get("data") or b""),
                content_type=str(blob.get("content_type") or "application/octet-stream"),
                content_id=str(blob.get("content_id") or ""),
                is_inline=bool(blob.get("is_inline", False)),
            )
            saved_atts.append(saved)

        has_att = 1 if saved_atts else 0
        with self._connect() as conn:
            resolved_tid = self._resolve_thread_id(
                conn,
                account_id=account_id,
                subject=subject,
                rfc_message_id=rfc_message_id,
                in_reply_to=in_reply_to,
                references=refs,
                explicit_thread_id=thread_id,
            )
            existing = conn.execute("SELECT * FROM messages WHERE message_id = ?", (mid,)).fetchone()
            if existing:
                edit_hist = json.loads(existing["edit_history_json"] or "[]")
                if existing["body_text"] != body_text and body_text:
                    edit_hist.append({"previous_body": existing["body_text"], "recorded_at": now})
                conn.execute(
                    """
                    UPDATE messages
                    SET folder_name=?, folder_id=?, subject=?, body_text=?, body_html=?, edit_history_json=?,
                        flags_json=?, is_read=?, is_starred=?, has_attachments=?, attachments_json=?,
                        sha256=?, updated_at=?
                    WHERE message_id=?
                    """,
                    (
                        folder_name or existing["folder_name"],
                        folder_id or existing["folder_id"],
                        subject or existing["subject"],
                        body_text or existing["body_text"],
                        body_html or existing["body_html"],
                        json.dumps(edit_hist),
                        json.dumps(flags if flags is not None else json.loads(existing["flags_json"] or "[]")),
                        1 if is_read else 0,
                        1 if is_starred else 0,
                        max(has_att, int(existing["has_attachments"] or 0)),
                        json.dumps(saved_atts or json.loads(existing["attachments_json"] or "[]")),
                        digest,
                        now,
                        mid,
                    ),
                )
            else:
                conn.execute(
                    """
                    INSERT INTO messages (
                        message_id, account_id, provider, folder_id, folder_name, thread_id,
                        rfc_message_id, in_reply_to, references_json, uid, graph_id,
                        subject, sender_name, sender_email, to_json, cc_json, bcc_json, reply_to,
                        direction, body_text, body_html, original_body_text, edit_history_json,
                        flags_json, is_read, is_starred, has_attachments, attachments_json,
                        sent_at, received_at, source, raw_size_bytes, sha256, raw_headers_json,
                        created_at, updated_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, '[]', ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        mid,
                        account_id,
                        prov,
                        folder_id,
                        folder_name,
                        resolved_tid,
                        rfc_message_id,
                        in_reply_to,
                        json.dumps(refs),
                        uid,
                        graph_id,
                        subject,
                        sender_name,
                        sender_email,
                        json.dumps(to_list),
                        json.dumps(cc_list),
                        json.dumps(bcc_list),
                        reply_to,
                        direction,
                        body_text,
                        body_html,
                        body_text,
                        json.dumps(flags or []),
                        1 if is_read else 0,
                        1 if is_starred else 0,
                        has_att,
                        json.dumps(saved_atts),
                        sent_at or ts,
                        ts,
                        source,
                        int(raw_size_bytes or len(body_text.encode("utf-8"))),
                        digest,
                        json.dumps(raw_headers or {}),
                        now,
                        now,
                    ),
                )

            self._refresh_thread(conn, resolved_tid, account_id=account_id, subject=subject)
            self._upsert_fts(
                conn,
                item_type="message",
                item_id=mid,
                provider=prov,
                account_id=account_id,
                folder=folder_name,
                sender=f"{sender_name} {sender_email}".strip(),
                recipients=" ".join(to_list + cc_list),
                subject=subject,
                body=body_text,
                timestamp=ts,
            )
            row = conn.execute("SELECT * FROM messages WHERE message_id = ?", (mid,)).fetchone()
        self._evaluate_watch_rules(
            account_id=account_id,
            folder=folder_name,
            sender=f"{sender_name} {sender_email}",
            text=f"{subject}\n{body_text}",
            has_attachments=bool(has_att),
        )
        return self._msg_row(row, policy=None)

    def _refresh_thread(self, conn: sqlite3.Connection, thread_id: str, *, account_id: str, subject: str) -> None:
        rows = conn.execute(
            "SELECT sender_name, sender_email, to_json, folder_name, is_read, has_attachments, received_at, body_text, subject "
            "FROM messages WHERE thread_id = ? ORDER BY received_at ASC",
            (thread_id,),
        ).fetchall()
        if not rows:
            return
        participants: list[str] = []
        folders: list[str] = []
        unread = 0
        any_att = 0
        last_ts = ""
        last_snip = ""
        subj_norm = normalize_subject(subject or rows[0]["subject"])
        for r in rows:
            s = (r["sender_email"] or r["sender_name"] or "").strip()
            if s and s not in participants:
                participants.append(s)
            for t in json.loads(r["to_json"] or "[]"):
                if t and t not in participants:
                    participants.append(t)
            fn = (r["folder_name"] or "").strip()
            if fn and fn not in folders:
                folders.append(fn)
            if not r["is_read"]:
                unread += 1
            if r["has_attachments"]:
                any_att = 1
            last_ts = r["received_at"] or last_ts
            last_snip = (r["body_text"] or "")[:200]
        now = _utc_now()
        conn.execute(
            """
            INSERT INTO threads (
                thread_id, account_id, subject_norm, participants_json, folder_names_json,
                message_count, unread_count, last_message_at, last_snippet, has_attachments, updated_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(thread_id) DO UPDATE SET
                subject_norm=excluded.subject_norm, participants_json=excluded.participants_json,
                folder_names_json=excluded.folder_names_json, message_count=excluded.message_count,
                unread_count=excluded.unread_count, last_message_at=excluded.last_message_at,
                last_snippet=excluded.last_snippet, has_attachments=excluded.has_attachments,
                updated_at=excluded.updated_at
            """,
            (
                thread_id,
                account_id,
                subj_norm,
                json.dumps(participants),
                json.dumps(folders),
                len(rows),
                unread,
                last_ts,
                last_snip,
                any_att,
                now,
            ),
        )

    def mark_remote_deletions(self, *, account_id: str, folder_name: str, seen_uids: set[str]) -> int:
        """Non-destructively tag messages whose IMAP UID disappeared remotely."""
        now = _utc_now()
        marked = 0
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT message_id, uid FROM messages WHERE account_id = ? AND folder_name = ? AND uid != '' AND deleted_remotely_at = ''",
                (account_id, folder_name),
            ).fetchall()
            for r in rows:
                if r["uid"] not in seen_uids:
                    conn.execute(
                        "UPDATE messages SET deleted_remotely_at = ?, updated_at = ? WHERE message_id = ?",
                        (now, now, r["message_id"]),
                    )
                    marked += 1
        return marked

    def list_threads(
        self,
        *,
        account_id: str | None = None,
        folder: str | None = None,
        unread_only: bool = False,
        limit: int = 50,
        policy: EmailPolicy | None = None,
    ) -> list[dict[str, Any]]:
        pol = self._policy(policy)
        clauses: list[str] = []
        params: list[Any] = []
        if account_id:
            clauses.append("account_id = ?")
            params.append(account_id)
        if unread_only:
            clauses.append("unread_count > 0")
        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        with self._connect() as conn:
            rows = conn.execute(
                f"SELECT * FROM threads {where} ORDER BY last_message_at DESC LIMIT ?",
                (*params, max(1, min(int(limit) * 2, 500))),
            ).fetchall()
        out: list[dict[str, Any]] = []
        for r in rows:
            folders = json.loads(r["folder_names_json"] or "[]")
            if folder and folder.strip().lower() not in {f.lower() for f in folders}:
                continue
            parts = json.loads(r["participants_json"] or "[]")
            if pol.is_ignored(
                account_id=r["account_id"],
                thread_id=r["thread_id"],
                folder=" ".join(folders),
                sender=" ".join(parts),
                text=f"{r['subject_norm']} {r['last_snippet']}",
            ):
                continue
            out.append(
                {
                    "thread_id": r["thread_id"],
                    "account_id": r["account_id"],
                    "subject": pol.redact_text(r["subject_norm"]),
                    "participants": parts,
                    "folders": folders,
                    "message_count": int(r["message_count"] or 0),
                    "unread_count": int(r["unread_count"] or 0),
                    "last_message_at": r["last_message_at"],
                    "last_snippet": pol.redact_text(r["last_snippet"]),
                    "has_attachments": bool(r["has_attachments"]),
                }
            )
            if len(out) >= limit:
                break
        return out

    def get_thread_messages(
        self,
        thread_id: str,
        *,
        limit: int = 100,
        policy: EmailPolicy | None = None,
    ) -> list[dict[str, Any]]:
        pol = self._policy(policy)
        pol.assert_allowed(thread_id=thread_id)
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM messages WHERE thread_id = ? ORDER BY received_at ASC LIMIT ?",
                (thread_id, max(1, min(int(limit), 500))),
            ).fetchall()
        out: list[dict[str, Any]] = []
        for r in rows:
            if not pol.is_provider_allowed(r["provider"]):
                continue
            recips = " ".join(json.loads(r["to_json"] or "[]") + json.loads(r["cc_json"] or "[]"))
            if pol.is_ignored(
                account_id=r["account_id"],
                sender=f"{r['sender_name']} {r['sender_email']}",
                recipients=recips,
                folder=r["folder_name"],
                thread_id=r["thread_id"],
                text=f"{r['subject']} {r['body_text']}",
            ):
                continue
            out.append(self._msg_row(r, policy=pol))
        return out

    def get_message(self, message_id: str, *, policy: EmailPolicy | None = None) -> dict[str, Any] | None:
        pol = self._policy(policy)
        with self._connect() as conn:
            r = conn.execute("SELECT * FROM messages WHERE message_id = ?", (message_id,)).fetchone()
        if not r:
            return None
        recips = " ".join(json.loads(r["to_json"] or "[]") + json.loads(r["cc_json"] or "[]"))
        pol.assert_allowed(
            provider=r["provider"],
            account_id=r["account_id"],
            sender=f"{r['sender_name']} {r['sender_email']}",
            recipients=recips,
            folder=r["folder_name"],
            thread_id=r["thread_id"],
            text=f"{r['subject']} {r['body_text']}",
        )
        return self._msg_row(r, policy=pol)

    def update_message_flags_local(
        self,
        message_id: str,
        *,
        is_read: bool | None = None,
        is_starred: bool | None = None,
        folder_name: str | None = None,
    ) -> dict[str, Any] | None:
        now = _utc_now()
        with self._connect() as conn:
            row = conn.execute("SELECT * FROM messages WHERE message_id = ?", (message_id,)).fetchone()
            if not row:
                return None
            new_read = row["is_read"] if is_read is None else (1 if is_read else 0)
            new_star = row["is_starred"] if is_starred is None else (1 if is_starred else 0)
            new_folder = folder_name or row["folder_name"]
            conn.execute(
                "UPDATE messages SET is_read=?, is_starred=?, folder_name=?, updated_at=? WHERE message_id=?",
                (new_read, new_star, new_folder, now, message_id),
            )
            self._refresh_thread(conn, row["thread_id"], account_id=row["account_id"], subject=row["subject"])
            updated = conn.execute("SELECT * FROM messages WHERE message_id = ?", (message_id,)).fetchone()
        return self._msg_row(updated, policy=self._policy())

    def list_attachments(
        self,
        *,
        message_id: str | None = None,
        account_id: str | None = None,
        limit: int = 100,
    ) -> list[dict[str, Any]]:
        clauses: list[str] = []
        params: list[Any] = []
        if message_id:
            clauses.append("message_id = ?")
            params.append(message_id)
        if account_id:
            clauses.append("account_id = ?")
            params.append(account_id)
        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        with self._connect() as conn:
            rows = conn.execute(
                f"SELECT * FROM attachments {where} ORDER BY created_at DESC LIMIT ?",
                (*params, max(1, min(int(limit), 500))),
            ).fetchall()
        return [
            {
                "attachment_id": r["attachment_id"],
                "message_id": r["message_id"],
                "account_id": r["account_id"],
                "filename": r["filename"],
                "content_type": r["content_type"],
                "size_bytes": int(r["size_bytes"] or 0),
                "is_inline": bool(r["is_inline"]),
                "local_path": r["local_path"],
                "sha256": r["sha256"],
                "created_at": r["created_at"],
            }
            for r in rows
        ]

    def _msg_row(self, r: sqlite3.Row, *, policy: EmailPolicy | None) -> dict[str, Any]:
        subject = policy.redact_text(r["subject"]) if policy else r["subject"]
        body_text = policy.redact_text(r["body_text"]) if policy else r["body_text"]
        orig_text = policy.redact_text(r["original_body_text"]) if policy else r["original_body_text"]
        return {
            "message_id": r["message_id"],
            "account_id": r["account_id"],
            "provider": r["provider"],
            "folder_name": r["folder_name"],
            "thread_id": r["thread_id"],
            "rfc_message_id": r["rfc_message_id"],
            "in_reply_to": r["in_reply_to"],
            "references": json.loads(r["references_json"] or "[]"),
            "uid": r["uid"],
            "graph_id": r["graph_id"],
            "subject": subject,
            "sender_name": r["sender_name"],
            "sender_email": r["sender_email"],
            "to": json.loads(r["to_json"] or "[]"),
            "cc": json.loads(r["cc_json"] or "[]"),
            "bcc": json.loads(r["bcc_json"] or "[]"),
            "reply_to": r["reply_to"],
            "direction": r["direction"],
            "body_text": body_text,
            "body_html": r["body_html"],
            "original_body_text": orig_text,
            "edit_history": json.loads(r["edit_history_json"] or "[]"),
            "flags": json.loads(r["flags_json"] or "[]"),
            "is_read": bool(r["is_read"]),
            "is_starred": bool(r["is_starred"]),
            "has_attachments": bool(r["has_attachments"]),
            "attachments": json.loads(r["attachments_json"] or "[]"),
            "sent_at": r["sent_at"],
            "received_at": r["received_at"],
            "deleted_remotely_at": r["deleted_remotely_at"],
            "source": r["source"],
            "raw_size_bytes": int(r["raw_size_bytes"] or 0),
            "sha256": r["sha256"],
        }

    # ── Drafts ───────────────────────────────────────────────────────────────

    def save_draft(
        self,
        *,
        account_id: str = "",
        mode: str = "send",
        to_addrs: list[str] | None = None,
        cc_addrs: list[str] | None = None,
        bcc_addrs: list[str] | None = None,
        subject: str = "",
        body_text: str = "",
        body_html: str = "",
        attachment_paths: list[str] | None = None,
        reply_to_message_id: str = "",
        thread_id: str = "",
        scheduled_for: str = "",
        status: str = "draft",
        metadata: dict[str, Any] | None = None,
        draft_id: str | None = None,
    ) -> dict[str, Any]:
        now = _utc_now()
        did = draft_id or f"drf_{uuid.uuid4().hex[:12]}"
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO drafts (
                    draft_id, account_id, mode, reply_to_message_id, thread_id,
                    to_json, cc_json, bcc_json, subject, body_text, body_html,
                    attachment_paths_json, scheduled_for, status, last_preview_at,
                    metadata_json, created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(draft_id) DO UPDATE SET
                    account_id=excluded.account_id, to_json=excluded.to_json, cc_json=excluded.cc_json,
                    bcc_json=excluded.bcc_json, subject=excluded.subject, body_text=excluded.body_text,
                    body_html=excluded.body_html, attachment_paths_json=excluded.attachment_paths_json,
                    scheduled_for=excluded.scheduled_for, status=excluded.status,
                    last_preview_at=excluded.last_preview_at, metadata_json=excluded.metadata_json,
                    updated_at=excluded.updated_at
                """,
                (
                    did,
                    account_id,
                    mode,
                    reply_to_message_id,
                    thread_id,
                    json.dumps(to_addrs or []),
                    json.dumps(cc_addrs or []),
                    json.dumps(bcc_addrs or []),
                    subject,
                    body_text,
                    body_html,
                    json.dumps(attachment_paths or []),
                    scheduled_for,
                    status,
                    now,
                    json.dumps(metadata or {}),
                    now,
                    now,
                ),
            )
            row = conn.execute("SELECT * FROM drafts WHERE draft_id = ?", (did,)).fetchone()
        return self._draft_row(row)

    def list_drafts(self, *, account_id: str | None = None, status: str | None = None, limit: int = 50) -> list[dict[str, Any]]:
        clauses: list[str] = []
        params: list[Any] = []
        if account_id:
            clauses.append("account_id = ?")
            params.append(account_id)
        if status:
            clauses.append("status = ?")
            params.append(status.strip().lower())
        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        with self._connect() as conn:
            rows = conn.execute(
                f"SELECT * FROM drafts {where} ORDER BY updated_at DESC LIMIT ?",
                (*params, max(1, min(int(limit), 200))),
            ).fetchall()
        return [self._draft_row(r) for r in rows]

    def mark_draft_sent(self, draft_id: str, external_id: str) -> dict[str, Any] | None:
        now = _utc_now()
        with self._connect() as conn:
            conn.execute(
                "UPDATE drafts SET status='sent', sent_external_id=?, updated_at=? WHERE draft_id=?",
                (external_id, now, draft_id),
            )
            row = conn.execute("SELECT * FROM drafts WHERE draft_id = ?", (draft_id,)).fetchone()
        return self._draft_row(row) if row else None

    def delete_draft(self, draft_id: str) -> bool:
        with self._connect() as conn:
            cur = conn.execute("DELETE FROM drafts WHERE draft_id = ?", (draft_id,))
            return cur.rowcount > 0

    def _draft_row(self, r: sqlite3.Row) -> dict[str, Any]:
        return {
            "draft_id": r["draft_id"],
            "account_id": r["account_id"],
            "mode": r["mode"],
            "reply_to_message_id": r["reply_to_message_id"],
            "thread_id": r["thread_id"],
            "to": json.loads(r["to_json"] or "[]"),
            "cc": json.loads(r["cc_json"] or "[]"),
            "bcc": json.loads(r["bcc_json"] or "[]"),
            "subject": r["subject"],
            "body_text": r["body_text"],
            "body_html": r["body_html"],
            "attachment_paths": json.loads(r["attachment_paths_json"] or "[]"),
            "scheduled_for": r["scheduled_for"],
            "status": r["status"],
            "last_preview_at": r["last_preview_at"],
            "sent_external_id": r["sent_external_id"],
            "metadata": json.loads(r["metadata_json"] or "{}"),
            "created_at": r["created_at"],
            "updated_at": r["updated_at"],
        }

    # ── Watch Rules & Audit Log ───────────────────────────────────────────────

    def add_watch_rule(
        self,
        *,
        name: str,
        account_id: str = "",
        folder_filter: str = "",
        sender_filter: str = "",
        domain_filter: str = "",
        keyword: str = "",
        has_attachments_only: bool = False,
        action: str = "notify_agent_board",
    ) -> dict[str, Any]:
        rid = f"wch_{uuid.uuid4().hex[:10]}"
        now = _utc_now()
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO watch_rules (
                    rule_id, name, account_id, folder_filter, sender_filter, domain_filter,
                    keyword, has_attachments_only, action, enabled, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?)
                """,
                (
                    rid,
                    name,
                    account_id,
                    folder_filter,
                    sender_filter,
                    domain_filter.lstrip("@").lower(),
                    keyword,
                    1 if has_attachments_only else 0,
                    action,
                    now,
                ),
            )
        return {
            "rule_id": rid,
            "name": name,
            "account_id": account_id,
            "folder_filter": folder_filter,
            "sender_filter": sender_filter,
            "domain_filter": domain_filter.lstrip("@").lower(),
            "keyword": keyword,
            "has_attachments_only": bool(has_attachments_only),
            "action": action,
            "enabled": True,
            "hits_count": 0,
            "created_at": now,
        }

    def list_watch_rules(self) -> list[dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute("SELECT * FROM watch_rules ORDER BY created_at DESC").fetchall()
        return [
            {
                "rule_id": r["rule_id"],
                "name": r["name"],
                "account_id": r["account_id"],
                "folder_filter": r["folder_filter"],
                "sender_filter": r["sender_filter"],
                "domain_filter": r["domain_filter"],
                "keyword": r["keyword"],
                "has_attachments_only": bool(r["has_attachments_only"]),
                "action": r["action"],
                "enabled": bool(r["enabled"]),
                "hits_count": int(r["hits_count"] or 0),
                "last_hit_at": r["last_hit_at"],
                "created_at": r["created_at"],
            }
            for r in rows
        ]

    def toggle_watch_rule(self, rule_id: str, enabled: bool) -> bool:
        with self._connect() as conn:
            cur = conn.execute("UPDATE watch_rules SET enabled=? WHERE rule_id=?", (1 if enabled else 0, rule_id))
            return cur.rowcount > 0

    def delete_watch_rule(self, rule_id: str) -> bool:
        with self._connect() as conn:
            cur = conn.execute("DELETE FROM watch_rules WHERE rule_id = ?", (rule_id,))
            return cur.rowcount > 0

    def _evaluate_watch_rules(
        self,
        *,
        account_id: str,
        folder: str,
        sender: str,
        text: str,
        has_attachments: bool,
    ) -> None:
        now = _utc_now()
        with self._connect() as conn:
            rules = conn.execute("SELECT * FROM watch_rules WHERE enabled = 1").fetchall()
            matched: list[str] = []
            for r in rules:
                if r["account_id"] and r["account_id"].lower() != account_id.lower():
                    continue
                if r["folder_filter"] and r["folder_filter"].lower() not in folder.lower():
                    continue
                if r["has_attachments_only"] and not has_attachments:
                    continue
                sf = str(r["sender_filter"] or "").strip().lower()
                df = str(r["domain_filter"] or "").strip().lower()
                kw = str(r["keyword"] or "").strip().lower()
                if sf and sf not in sender.lower():
                    continue
                if df and f"@{df}" not in sender.lower():
                    continue
                if kw and kw not in text.lower():
                    continue
                if sf or df or kw or r["has_attachments_only"]:
                    matched.append(r["rule_id"])
            for rid in matched:
                conn.execute(
                    "UPDATE watch_rules SET hits_count = hits_count + 1, last_hit_at = ? WHERE rule_id = ?",
                    (now, rid),
                )

    def record_audit(
        self,
        *,
        action: str,
        provider: str = "",
        account_id: str = "",
        dry_run: bool = True,
        status: str = "ok",
        summary: str = "",
        details: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        aid = f"aud_{uuid.uuid4().hex[:14]}"
        now = _utc_now()
        payload_str = json.dumps(details or {}, sort_keys=True)
        digest = _sha256_text(f"{aid}|{action}|{provider}|{now}|{payload_str}")
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO audit_log (audit_id, action, provider, account_id, dry_run, status, summary, sha256, details_json, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (aid, action, provider, account_id, 1 if dry_run else 0, status, summary, digest, payload_str, now),
            )
        return {
            "audit_id": aid,
            "action": action,
            "provider": provider,
            "dry_run": bool(dry_run),
            "status": status,
            "summary": summary,
            "sha256": digest,
            "created_at": now,
        }

    def list_audit_log(self, *, limit: int = 50) -> list[dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM audit_log ORDER BY created_at DESC LIMIT ?",
                (max(1, min(int(limit), 500)),),
            ).fetchall()
        return [
            {
                "audit_id": r["audit_id"],
                "action": r["action"],
                "provider": r["provider"],
                "account_id": r["account_id"],
                "dry_run": bool(r["dry_run"]),
                "status": r["status"],
                "summary": r["summary"],
                "sha256": r["sha256"],
                "details": json.loads(r["details_json"] or "{}"),
                "created_at": r["created_at"],
            }
            for r in rows
        ]

    # ── FTS5 Search & Stats ───────────────────────────────────────────────────

    def search(
        self,
        query: str,
        *,
        account_id: str | None = None,
        provider: str | None = None,
        folder: str | None = None,
        limit: int = 30,
        policy: EmailPolicy | None = None,
    ) -> list[dict[str, Any]]:
        pol = self._policy(policy)
        clean_q = (query or "").strip()
        if not clean_q:
            return []
        safe_q = " ".join(f'"{tok.replace(chr(34), "")}"' for tok in clean_q.split() if tok.strip())
        clauses = ["vault_fts MATCH ?"]
        params: list[Any] = [safe_q]
        if account_id:
            clauses.append("account_id = ?")
            params.append(account_id)
        if provider:
            clauses.append("provider = ?")
            params.append(provider.strip().lower())
        if folder:
            clauses.append("folder = ?")
            params.append(folder)
        sql = f"""
            SELECT item_type, item_id, provider, account_id, folder, sender, recipients, subject, body, timestamp,
                   bm25(vault_fts) AS rank
            FROM vault_fts
            WHERE {' AND '.join(clauses)}
            ORDER BY rank ASC
            LIMIT ?
        """
        with self._connect() as conn:
            rows = conn.execute(sql, (*params, max(1, min(int(limit) * 2, 400)))).fetchall()
        results: list[dict[str, Any]] = []
        for r in rows:
            if not pol.is_provider_allowed(r["provider"]):
                continue
            if pol.is_ignored(
                account_id=r["account_id"],
                sender=r["sender"],
                recipients=r["recipients"],
                folder=r["folder"],
                text=f"{r['subject']} {r['body']}",
            ):
                continue
            results.append(
                {
                    "item_type": r["item_type"],
                    "item_id": r["item_id"],
                    "provider": r["provider"],
                    "account_id": r["account_id"],
                    "folder": r["folder"],
                    "sender": r["sender"],
                    "subject": pol.redact_text(r["subject"]),
                    "snippet": pol.redact_text(r["body"])[:360],
                    "timestamp": r["timestamp"],
                }
            )
            if len(results) >= limit:
                break
        return results

    def get_stats(self, *, policy: EmailPolicy | None = None) -> dict[str, Any]:
        pol = self._policy(policy)
        with self._connect() as conn:
            counts = {
                "accounts": conn.execute("SELECT COUNT(*) FROM accounts").fetchone()[0],
                "folders": conn.execute("SELECT COUNT(*) FROM folders").fetchone()[0],
                "threads": conn.execute("SELECT COUNT(*) FROM threads").fetchone()[0],
                "messages": conn.execute("SELECT COUNT(*) FROM messages").fetchone()[0],
                "attachments": conn.execute("SELECT COUNT(*) FROM attachments").fetchone()[0],
                "drafts": conn.execute("SELECT COUNT(*) FROM drafts WHERE status != 'sent'").fetchone()[0],
                "watch_rules": conn.execute("SELECT COUNT(*) FROM watch_rules WHERE enabled = 1").fetchone()[0],
            }
            by_prov: dict[str, dict[str, int]] = {}
            for prov in SUPPORTED_PROVIDERS:
                by_prov[prov] = {
                    "accounts": conn.execute("SELECT COUNT(*) FROM accounts WHERE provider=?", (prov,)).fetchone()[0],
                    "messages": conn.execute("SELECT COUNT(*) FROM messages WHERE provider=?", (prov,)).fetchone()[0],
                }
        return {
            "db_path": str(self.db_path),
            "counts": counts,
            "by_provider": by_prov,
            "policy_locked": pol.locked,
            "read_only_mode": pol.read_only_mode,
        }

    # ── SHA-256 Verified Export Bundle ────────────────────────────────────────

    def export_archive_bundle(
        self,
        *,
        account_id: str | None = None,
        folder: str | None = None,
        output_dir: Path | None = None,
        label: str = "email-archive",
        policy: EmailPolicy | None = None,
    ) -> dict[str, Any]:
        pol = self._policy(policy)
        base_out = ensure_private_dir(output_dir or get_default_exports_dir())
        stamp = dt.datetime.now(dt.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        safe_label = "".join(c if c.isalnum() or c in "-_" else "_" for c in (label or "email-archive"))[:48]
        bundle_dir = ensure_private_dir(base_out / f"{safe_label}_{stamp}")

        threads = self.list_threads(account_id=account_id, folder=folder, limit=500, policy=pol)
        messages: list[dict[str, Any]] = []
        for t in threads:
            messages.extend(self.get_thread_messages(t["thread_id"], limit=500, policy=pol))

        json_path = bundle_dir / "archive.json"
        json_path.write_text(
            json.dumps(
                {
                    "exported_at": _utc_now(),
                    "account_filter": account_id or "all",
                    "folder_filter": folder or "all",
                    "threads": threads,
                    "messages": messages,
                },
                indent=2,
            )
            + "\n",
            encoding="utf-8",
        )

        csv_path = bundle_dir / "messages.csv"
        with csv_path.open("w", newline="", encoding="utf-8") as fh:
            w = csv.writer(fh)
            w.writerow(["message_id", "account_id", "folder", "received_at", "sender", "to", "subject", "sha256"])
            for m in messages:
                w.writerow(
                    [
                        m["message_id"],
                        m["account_id"],
                        m["folder_name"],
                        m["received_at"],
                        f"{m['sender_name']} <{m['sender_email']}>".strip(),
                        ", ".join(m["to"]),
                        m["subject"],
                        m["sha256"],
                    ]
                )

        md_lines = [
            f"# Roshi's Email MCP — Verified Local Archive ({account_id or 'All Accounts'})",
            f"- Exported: `{_utc_now()}`",
            f"- Threads: `{len(threads)}` | Messages: `{len(messages)}`",
            "",
            "## Messages",
        ]
        for m in messages[:250]:
            md_lines.append(
                f"- **[{m['folder_name']}] {m['received_at']} — {m['sender_email'] or m['sender_name']}**: "
                f"**{m['subject']}** — {m['body_text'][:240]} (`{m['sha256'][:12]}`)"
            )
        md_path = bundle_dir / "archive.md"
        md_path.write_text("\n".join(md_lines) + "\n", encoding="utf-8")

        files = [json_path, csv_path, md_path]
        manifest = {
            "service": "roshi-email-mcp",
            "exported_at": _utc_now(),
            "account_filter": account_id or "all",
            "folder_filter": folder or "all",
            "counts": {"threads": len(threads), "messages": len(messages)},
            "files": [{"name": f.name, "bytes": f.stat().st_size, "sha256": _sha256_file(f)} for f in files],
        }
        manifest_path = bundle_dir / "manifest.json"
        manifest_path.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
        manifest_sha = _sha256_file(manifest_path)

        self.record_audit(
            action="export_archive_bundle",
            account_id=account_id or "all",
            dry_run=False,
            status="ok",
            summary=f"Exported {len(threads)} threads, {len(messages)} messages to {bundle_dir}",
            details={"manifest_sha256": manifest_sha, "bundle_dir": str(bundle_dir)},
        )
        return {
            "status": "exported",
            "bundle_dir": str(bundle_dir),
            "manifest_path": str(manifest_path),
            "manifest_sha256": manifest_sha,
            "counts": manifest["counts"],
            "files": manifest["files"],
        }
