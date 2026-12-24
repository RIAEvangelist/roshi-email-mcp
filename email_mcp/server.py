"""Roshi's Email MCP — FastMCP Server (stdio & Streamable HTTP).

100% local universal non-Gmail email MCP covering IMAP/SMTP (SSL/STARTTLS/Proton Bridge),
Microsoft 365 / Outlook Graph API, and offline .eml/.mbox/.pst-extracted archives.
"""

from __future__ import annotations

import json
import sys
from typing import Any

try:
    from mcp.server.mcpserver import MCPServer as FastMCP
except ImportError:  # pragma: no cover - mcp 1.x fallback
    from mcp.server.fastmcp import FastMCP

from . import CANONICAL_URL, DEFAULT_DASHBOARD_PORT, SERVICE_ID, SERVICE_NAME, SUPPORTED_PROVIDERS, __version__
from .config import get_service_root
from .desktop_app import open_dashboard_window
from .graph_api import MicrosoftGraphMailClient, store_microsoft_graph_credentials
from .hosting import disable_intranet, enable_intranet, get_hosting_status, rotate_token
from .imap_smtp import ImapSmtpClient, store_imap_smtp_credentials
from .importers import import_email_archive
from .policy import load_policy, save_policy
from .process_identity import apply_current_process_identity
from .roshi_ecosystem import (
    ensure_service_started_via_server_manager,
    get_ecosystem_status,
    register_with_server_manager,
)
from .vault import EmailVault

mcp = FastMCP(
    name=SERVICE_ID,
    instructions=(
        "Roshi's Email MCP — 100% local universal non-Gmail email integration covering IMAP/SMTP, "
        "Proton Mail Bridge, Microsoft 365 / Outlook Graph API, and offline .eml/.mbox/.pst-extracted archives. "
        "Always preview outbound sends, replies, and message state changes with dry_run=True first, "
        "and confirm exact recipients, subject, attachments, and body with the user before passing "
        "dry_run=False, confirm=True. Never leak passwords, app passwords, or OAuth tokens."
    ),
)

_VAULT = EmailVault()
_IMAP = ImapSmtpClient(vault=_VAULT)
_GRAPH = MicrosoftGraphMailClient(vault=_VAULT)


def _json(data: Any) -> str:
    return json.dumps(data, indent=2, default=str)


@mcp.tool()
def email_doctor() -> str:
    """Inspect Roshi's Email MCP health, storage paths, vault counts, privacy policy, and Roshi ecosystem status."""
    return _json(
        {
            "service_id": SERVICE_ID,
            "service_name": SERVICE_NAME,
            "version": __version__,
            "canonical_url": f"{CANONICAL_URL}/",
            "supported_providers": list(SUPPORTED_PROVIDERS),
            "storage_root": str(get_service_root()),
            "vault": _VAULT.get_stats(),
            "hosting": get_hosting_status(),
            "ecosystem": get_ecosystem_status(),
            "policy": load_policy().to_dict(),
        }
    )


@mcp.tool()
def list_accounts(provider: str | None = None) -> str:
    """List configured non-Gmail email accounts and imported offline archives."""
    return _json({"accounts": _VAULT.list_accounts(provider=provider)})


@mcp.tool()
def configure_imap_smtp_account(
    account_id: str,
    email_address: str,
    password: str,
    provider: str = "imap_smtp",
    username: str = "",
    imap_host: str = "",
    imap_port: int = 0,
    imap_security: str = "",
    smtp_host: str = "",
    smtp_port: int = 0,
    smtp_security: str = "",
    display_name: str = "",
    auth_mode: str = "password",
) -> str:
    """Encrypt (DPAPI/PBKDF2) and store IMAP/SMTP or Proton Mail Bridge credentials locally."""
    return _json(
        store_imap_smtp_credentials(
            account_id=account_id,
            provider=provider,
            email_address=email_address,
            password=password,
            username=username,
            imap_host=imap_host,
            imap_port=imap_port,
            imap_security=imap_security,
            smtp_host=smtp_host,
            smtp_port=smtp_port,
            smtp_security=smtp_security,
            display_name=display_name,
            auth_mode=auth_mode,
            vault=_VAULT,
        )
    )


@mcp.tool()
def configure_microsoft_graph_account(
    account_id: str,
    access_token: str,
    email_address: str = "",
    display_name: str = "",
    refresh_token: str = "",
    client_id: str = "",
    tenant_id: str = "common",
) -> str:
    """Encrypt (DPAPI/PBKDF2) and store Microsoft 365 / Outlook Graph API OAuth credentials locally."""
    return _json(
        store_microsoft_graph_credentials(
            account_id=account_id,
            access_token=access_token,
            email_address=email_address,
            display_name=display_name,
            refresh_token=refresh_token,
            client_id=client_id,
            tenant_id=tenant_id,
            vault=_VAULT,
        )
    )


@mcp.tool()
def verify_email_account(account_id: str) -> str:
    """Verify stored IMAP/SMTP or Microsoft 365 Graph connectivity and discover mailbox folders."""
    acct = _VAULT.get_account(account_id)
    if not acct:
        raise LookupError(f"Unknown account_id: {account_id!r}")
    if acct["provider"] == "microsoft_graph":
        return _json(_GRAPH.verify_account(account_id))
    return _json(_IMAP.verify_account(account_id))


@mcp.tool()
def list_folders(account_id: str | None = None, refresh_remote: bool = False) -> str:
    """List mailbox folders from the local vault (or refresh live from IMAP when refresh_remote=True)."""
    if refresh_remote and account_id:
        acct = _VAULT.get_account(account_id)
        if acct and acct["provider"] != "microsoft_graph" and acct["provider"] != "local_archive":
            return _json({"folders": _IMAP.list_folders(account_id, persist=True)})
    return _json({"folders": _VAULT.list_folders(account_id=account_id)})


@mcp.tool()
def sync_mailbox(account_id: str, folder: str = "INBOX", limit: int = 30) -> str:
    """Sync messages and attachments from an IMAP/Proton Bridge or Microsoft 365 Graph folder into the local SHA-256 FTS5 vault."""
    acct = _VAULT.get_account(account_id)
    if not acct:
        raise LookupError(f"Unknown account_id: {account_id!r}")
    if acct["provider"] == "microsoft_graph":
        return _json(_GRAPH.sync_messages(account_id, folder=folder, limit=limit))
    return _json(_IMAP.sync_folder(account_id, folder=folder, limit=limit))


@mcp.tool()
def list_threads(
    account_id: str | None = None,
    folder: str | None = None,
    unread_only: bool = False,
    limit: int = 50,
) -> str:
    """List vaulted email threads ordered by most recent message."""
    return _json(
        {"threads": _VAULT.list_threads(account_id=account_id, folder=folder, unread_only=unread_only, limit=limit)}
    )


@mcp.tool()
def get_thread_messages(thread_id: str, limit: int = 100) -> str:
    """Read all messages inside a vaulted email thread (policy & redaction enforced)."""
    return _json({"thread_id": thread_id, "messages": _VAULT.get_thread_messages(thread_id, limit=limit)})


@mcp.tool()
def get_message(message_id: str) -> str:
    """Read a single vaulted email message and its attachment metadata."""
    return _json({"message": _VAULT.get_message(message_id)})


@mcp.tool()
def list_attachments(message_id: str | None = None, account_id: str | None = None, limit: int = 100) -> str:
    """List locally saved email attachments with SHA-256 digests and paths."""
    return _json({"attachments": _VAULT.list_attachments(message_id=message_id, account_id=account_id, limit=limit)})


@mcp.tool()
def search_email_vault(
    query: str,
    account_id: str | None = None,
    provider: str | None = None,
    folder: str | None = None,
    limit: int = 30,
) -> str:
    """Full-text FTS5 search across all locally vaulted IMAP, Proton Bridge, M365, and imported archive messages."""
    return _json(
        {
            "query": query,
            "results": _VAULT.search(query, account_id=account_id, provider=provider, folder=folder, limit=limit),
        }
    )


@mcp.tool()
def send_email(
    account_id: str,
    to_addrs: list[str],
    subject: str,
    body_text: str,
    cc_addrs: list[str] | None = None,
    bcc_addrs: list[str] | None = None,
    body_html: str = "",
    attachment_paths: list[str] | None = None,
    dry_run: bool = True,
    confirm: bool = False,
) -> str:
    """Send an email via SMTP, Proton Bridge, or Microsoft 365 Graph. ALWAYS defaults to dry_run=True preview; requires dry_run=False and confirm=True."""
    acct = _VAULT.get_account(account_id)
    if not acct:
        raise LookupError(f"Unknown account_id: {account_id!r}")
    if acct["provider"] == "microsoft_graph":
        return _json(
            _GRAPH.send_email(
                account_id=account_id,
                to_addrs=to_addrs,
                cc_addrs=cc_addrs,
                bcc_addrs=bcc_addrs,
                subject=subject,
                body_text=body_text,
                body_html=body_html,
                attachment_paths=attachment_paths,
                dry_run=dry_run,
                confirm=confirm,
            )
        )
    return _json(
        _IMAP.send_email(
            account_id=account_id,
            to_addrs=to_addrs,
            cc_addrs=cc_addrs,
            bcc_addrs=bcc_addrs,
            subject=subject,
            body_text=body_text,
            body_html=body_html,
            attachment_paths=attachment_paths,
            dry_run=dry_run,
            confirm=confirm,
        )
    )


@mcp.tool()
def reply_to_email(
    account_id: str,
    message_id: str,
    body_text: str,
    reply_all: bool = False,
    body_html: str = "",
    attachment_paths: list[str] | None = None,
    dry_run: bool = True,
    confirm: bool = False,
) -> str:
    """Reply to a vaulted email with proper In-Reply-To / References threading. ALWAYS defaults to dry_run=True preview; requires dry_run=False and confirm=True."""
    orig = _VAULT.get_message(message_id)
    if not orig:
        raise LookupError(f"Message {message_id!r} not found.")
    to_addrs = [orig["reply_to"] or orig["sender_email"]] if (orig["reply_to"] or orig["sender_email"]) else []
    cc_addrs: list[str] = []
    if reply_all:
        cc_addrs = [addr for addr in (orig.get("to") or []) + (orig.get("cc") or []) if addr not in to_addrs]
    subj = orig["subject"] if orig["subject"].lower().startswith("re:") else f"Re: {orig['subject']}"
    refs = list(orig.get("references") or [])
    if orig.get("rfc_message_id") and orig["rfc_message_id"] not in refs:
        refs.append(orig["rfc_message_id"])

    acct = _VAULT.get_account(account_id)
    if acct and acct["provider"] == "microsoft_graph":
        return _json(
            _GRAPH.send_email(
                account_id=account_id,
                to_addrs=to_addrs,
                cc_addrs=cc_addrs,
                subject=subj,
                body_text=body_text,
                body_html=body_html,
                attachment_paths=attachment_paths,
                dry_run=dry_run,
                confirm=confirm,
            )
        )
    return _json(
        _IMAP.send_email(
            account_id=account_id,
            to_addrs=to_addrs,
            cc_addrs=cc_addrs,
            subject=subj,
            body_text=body_text,
            body_html=body_html,
            attachment_paths=attachment_paths,
            in_reply_to=orig.get("rfc_message_id") or "",
            references=refs,
            dry_run=dry_run,
            confirm=confirm,
        )
    )


@mcp.tool()
def manage_message_state(
    account_id: str,
    message_id: str,
    action: str,
    target_folder: str = "",
    dry_run: bool = True,
    confirm: bool = False,
) -> str:
    """Update message flags or folder ('mark_read' | 'mark_unread' | 'star' | 'unstar' | 'move'). ALWAYS defaults to dry_run=True preview."""
    acct = _VAULT.get_account(account_id)
    if acct and acct["provider"] == "microsoft_graph":
        return _json(
            _GRAPH.manage_message_state(
                account_id=account_id,
                message_id=message_id,
                action=action,
                target_folder=target_folder,
                dry_run=dry_run,
                confirm=confirm,
            )
        )
    return _json(
        _IMAP.manage_message_flags(
            account_id=account_id,
            message_id=message_id,
            action=action,
            target_folder=target_folder,
            dry_run=dry_run,
            confirm=confirm,
        )
    )


@mcp.tool()
def manage_drafts(
    action: str = "list",
    account_id: str | None = None,
    draft_id: str | None = None,
    to_addrs: list[str] | None = None,
    subject: str = "",
    body_text: str = "",
) -> str:
    """Manage local staged email drafts (action='list' | 'save' | 'delete')."""
    act = action.strip().lower()
    if act == "save":
        return _json(
            {
                "draft": _VAULT.save_draft(
                    account_id=account_id or "",
                    to_addrs=to_addrs,
                    subject=subject,
                    body_text=body_text,
                    draft_id=draft_id,
                )
            }
        )
    if act == "delete":
        if not draft_id:
            raise ValueError("draft_id is required for action='delete'.")
        return _json({"deleted": _VAULT.delete_draft(draft_id), "draft_id": draft_id})
    return _json({"drafts": _VAULT.list_drafts(account_id=account_id)})


@mcp.tool()
def import_email_archive_tool(source_path: str, account_id: str = "", folder_name: str = "") -> str:
    """Import offline .eml, .mbox, .zip, or .pst-extracted directories into the local SHA-256 FTS5 vault."""
    return _json(import_email_archive(_VAULT, source_path, account_id=account_id, folder_name=folder_name))


@mcp.tool()
def export_email_archive(account_id: str | None = None, folder: str | None = None, label: str = "email-archive") -> str:
    """Export a SHA-256 verified archive bundle (JSON, CSV, Markdown + manifest.json) to `<TWiN/Roshi-MCP>/email/exports/`."""
    return _json(_VAULT.export_archive_bundle(account_id=account_id, folder=folder, label=label))


@mcp.tool()
def manage_watch_rules(
    action: str = "list",
    rule_id: str | None = None,
    name: str = "",
    account_id: str = "",
    folder_filter: str = "",
    sender_filter: str = "",
    domain_filter: str = "",
    keyword: str = "",
    has_attachments_only: bool = False,
    enabled: bool = True,
) -> str:
    """Manage local email watch rules (action='list' | 'add' | 'toggle' | 'delete')."""
    act = action.strip().lower()
    if act == "add":
        return _json(
            {
                "rule": _VAULT.add_watch_rule(
                    name=name or f"Watch {keyword or sender_filter or domain_filter}",
                    account_id=account_id,
                    folder_filter=folder_filter,
                    sender_filter=sender_filter,
                    domain_filter=domain_filter,
                    keyword=keyword,
                    has_attachments_only=has_attachments_only,
                )
            }
        )
    if act == "toggle" and rule_id:
        return _json({"updated": _VAULT.toggle_watch_rule(rule_id, enabled), "rule_id": rule_id})
    if act == "delete" and rule_id:
        return _json({"deleted": _VAULT.delete_watch_rule(rule_id), "rule_id": rule_id})
    return _json({"rules": _VAULT.list_watch_rules()})


@mcp.tool()
def manage_privacy_policy(
    action: str = "get",
    read_only_mode: bool | None = None,
    allowed_providers: list[str] | None = None,
    add_ignored_sender: str = "",
    add_ignored_domain: str = "",
    add_ignored_folder: str = "",
    add_ignored_keyword: str = "",
) -> str:
    """Inspect or tighten the local Email privacy & safety policy (cannot weaken a CLI-locked policy)."""
    pol = load_policy()
    if action.strip().lower() == "update":
        if read_only_mode is not None:
            pol.read_only_mode = bool(read_only_mode)
        if allowed_providers is not None:
            pol.allowed_providers = [str(p) for p in allowed_providers]
        if add_ignored_sender and add_ignored_sender not in pol.ignored_senders:
            pol.ignored_senders.append(add_ignored_sender)
        if add_ignored_domain and add_ignored_domain not in pol.ignored_domains:
            pol.ignored_domains.append(add_ignored_domain)
        if add_ignored_folder and add_ignored_folder not in pol.ignored_folders:
            pol.ignored_folders.append(add_ignored_folder)
        if add_ignored_keyword and add_ignored_keyword not in pol.ignored_keywords:
            pol.ignored_keywords.append(add_ignored_keyword)
        pol = save_policy(pol, from_cli=False)
    return _json(pol.to_dict())


@mcp.tool()
def manage_hosting(action: str = "status", require_auth: bool = True, port: int = DEFAULT_DASHBOARD_PORT) -> str:
    """Manage Local-Only vs opt-in Intranet (LAN) hosting for Roshi's Email Studio (action='status'|'enable_intranet'|'disable_intranet'|'rotate_token'|'start')."""
    act = action.strip().lower()
    if act == "enable_intranet":
        return _json(enable_intranet(require_auth=require_auth, port=port))
    if act == "disable_intranet":
        return _json(disable_intranet(port=port))
    if act == "rotate_token":
        return _json(rotate_token(port=port))
    if act == "start":
        return _json(ensure_service_started_via_server_manager(port=port))
    return _json(get_hosting_status(port=port))


@mcp.tool()
def open_dashboard(url_path: str = "/", port: int = DEFAULT_DASHBOARD_PORT) -> str:
    """Start Roshi's Email Studio daemon (via Server Manager when online) and open `https://roshi.mail.local/` in a chromeless desktop app window."""
    return _json(open_dashboard_window(port=port, url_path=url_path))


def main() -> None:
    apply_current_process_identity(SERVICE_ID, SERVICE_NAME)
    register_with_server_manager(port=DEFAULT_DASHBOARD_PORT, expected_exposure="local_only")
    if "--http" in sys.argv:
        mcp.run(transport="streamable-http")
    else:
        mcp.run(transport="stdio")


if __name__ == "__main__":
    main()
