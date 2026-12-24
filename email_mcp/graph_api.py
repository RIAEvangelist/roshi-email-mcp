"""Microsoft 365 / Outlook Graph API v1.0 client for Roshi's Email MCP."""

from __future__ import annotations

import base64
from pathlib import Path
from typing import Any

import httpx

from .config import MS_GRAPH_BASE_URL, get_default_config_dir, mask_secret
from .crypto import read_encrypted_json, safe_account_token_path, write_encrypted_json
from .policy import EmailPolicy, load_policy
from .vault import EmailVault


def store_microsoft_graph_credentials(
    *,
    account_id: str,
    access_token: str,
    email_address: str = "",
    display_name: str = "",
    refresh_token: str = "",
    client_id: str = "",
    tenant_id: str = "common",
    vault: EmailVault | None = None,
    config_dir: Path | None = None,
) -> dict[str, Any]:
    """Encrypt (DPAPI/PBKDF2) and store Microsoft 365 Graph OAuth credentials locally."""
    if not access_token.strip():
        raise ValueError("access_token cannot be empty.")
    cfg = config_dir or get_default_config_dir()
    secret_path = safe_account_token_path(account_id, cfg)
    write_encrypted_json(
        secret_path,
        {
            "account_id": account_id,
            "provider": "microsoft_graph",
            "email_address": email_address.strip(),
            "access_token": access_token.strip(),
            "refresh_token": refresh_token.strip(),
            "client_id": client_id.strip(),
            "tenant_id": tenant_id.strip() or "common",
        },
        config_dir=cfg,
    )
    v = vault or EmailVault(config_dir=cfg)
    acct = v.upsert_account(
        provider="microsoft_graph",
        account_id=account_id,
        email_address=email_address.strip(),
        display_name=display_name or email_address.strip() or account_id,
        graph_tenant_id=tenant_id.strip() or "common",
        graph_client_id=client_id.strip(),
        auth_mode="oauth2_graph",
        token_configured=True,
        secret_preview=access_token,
        status="configured",
    )
    v.record_audit(
        action="store_microsoft_graph_credentials",
        provider="microsoft_graph",
        account_id=account_id,
        dry_run=False,
        status="ok",
        summary=f"Encrypted Microsoft Graph token stored for {account_id} ({mask_secret(access_token)})",
    )
    return {"status": "stored", "account": acct, "secret_file": str(secret_path)}


class MicrosoftGraphMailClient:
    """Microsoft Graph `/me/mailFolders` & `/me/messages` & `/me/sendMail` client."""

    def __init__(
        self,
        *,
        vault: EmailVault | None = None,
        config_dir: Path | None = None,
        transport: httpx.BaseTransport | None = None,
    ) -> None:
        self.config_dir = config_dir or get_default_config_dir()
        self.vault = vault or EmailVault(config_dir=self.config_dir)
        self._transport = transport

    def _policy(self) -> EmailPolicy:
        return load_policy(self.config_dir)

    def _load_creds(self, account_id: str) -> dict[str, Any]:
        p = safe_account_token_path(account_id, self.config_dir)
        if not p.is_file():
            raise FileNotFoundError(f"No stored Graph credentials for {account_id!r}.")
        return read_encrypted_json(p, config_dir=self.config_dir)

    def _client(self, token: str) -> httpx.Client:
        return httpx.Client(
            base_url=MS_GRAPH_BASE_URL,
            headers={"Authorization": f"Bearer {token}", "Accept": "application/json"},
            timeout=25.0,
            transport=self._transport,
        )

    def verify_account(self, account_id: str) -> dict[str, Any]:
        self._policy().assert_allowed(provider="microsoft_graph", account_id=account_id)
        creds = self._load_creds(account_id)
        with self._client(str(creds["access_token"])) as cli:
            me_resp = cli.get("/me")
            me_resp.raise_for_status()
            me = me_resp.json()
            fld_resp = cli.get("/me/mailFolders", params={"$top": 50})
            fld_resp.raise_for_status()
            folders = fld_resp.json().get("value") or []

        email_addr = str(me.get("mail") or me.get("userPrincipalName") or creds.get("email_address") or "")
        disp = str(me.get("displayName") or email_addr)
        self.vault.upsert_account(
            provider="microsoft_graph",
            account_id=account_id,
            email_address=email_addr,
            display_name=disp,
            status="connected",
        )
        for f in folders:
            self.vault.upsert_folder(
                account_id=account_id,
                folder_id=f"{account_id}::graph::{f.get('id', '')}",
                name=str(f.get("displayName") or "Folder"),
                full_path=str(f.get("displayName") or "Folder"),
                total_count=int(f.get("totalItemCount") or 0),
                unread_count=int(f.get("unreadItemCount") or 0),
                metadata={"graph_folder_id": f.get("id", "")},
            )
        return {
            "status": "verified",
            "account_id": account_id,
            "email_address": email_addr,
            "display_name": disp,
            "folders_discovered": len(folders),
        }

    def sync_messages(
        self,
        account_id: str,
        *,
        folder: str = "Inbox",
        limit: int = 30,
        download_attachments: bool = True,
    ) -> dict[str, Any]:
        pol = self._policy()
        pol.assert_allowed(provider="microsoft_graph", account_id=account_id, folder=folder)
        creds = self._load_creds(account_id)
        synced = 0
        with self._client(str(creds["access_token"])) as cli:
            fld_resp = cli.get("/me/mailFolders", params={"$top": 50})
            fld_resp.raise_for_status()
            folders = fld_resp.json().get("value") or []
            target_fid = ""
            for f in folders:
                dname = str(f.get("displayName") or "")
                if dname.lower() == folder.strip().lower() or str(f.get("id") or "") == folder:
                    target_fid = str(f.get("id") or "")
                    break
            url = f"/me/mailFolders/{target_fid}/messages" if target_fid else "/me/messages"
            resp = cli.get(
                url,
                params={
                    "$top": max(1, min(int(limit), 100)),
                    "$orderby": "receivedDateTime desc",
                },
            )
            resp.raise_for_status()
            items = resp.json().get("value") or []
            for m in items:
                gid = str(m.get("id") or "")
                from_info = (m.get("from") or {}).get("emailAddress") or {}
                sender_name = str(from_info.get("name") or "")
                sender_email = str(from_info.get("address") or "")
                to_addrs = [
                    str((r.get("emailAddress") or {}).get("address") or "")
                    for r in (m.get("toRecipients") or [])
                    if (r.get("emailAddress") or {}).get("address")
                ]
                cc_addrs = [
                    str((r.get("emailAddress") or {}).get("address") or "")
                    for r in (m.get("ccRecipients") or [])
                    if (r.get("emailAddress") or {}).get("address")
                ]
                body_obj = m.get("body") or {}
                ctype = str(body_obj.get("contentType") or "text").lower()
                content = str(body_obj.get("content") or "")
                body_html = content if ctype == "html" else ""
                body_text = str(m.get("bodyPreview") or "") if ctype == "html" else content

                att_blobs: list[dict[str, Any]] = []
                if download_attachments and m.get("hasAttachments") and gid:
                    ares = cli.get(f"/me/messages/{gid}/attachments")
                    if ares.status_code == 200:
                        for a in ares.json().get("value") or []:
                            b64 = a.get("contentBytes")
                            if b64:
                                att_blobs.append(
                                    {
                                        "filename": str(a.get("name") or "attachment.bin"),
                                        "content_type": str(a.get("contentType") or "application/octet-stream"),
                                        "data": base64.b64decode(b64),
                                        "content_id": str(a.get("contentId") or ""),
                                        "is_inline": bool(a.get("isInline", False)),
                                    }
                                )

                self.vault.upsert_message(
                    account_id=account_id,
                    provider="microsoft_graph",
                    folder_name=folder,
                    thread_id=f"thr_graph_{m.get('conversationId')}" if m.get("conversationId") else "",
                    rfc_message_id=str(m.get("internetMessageId") or ""),
                    graph_id=gid,
                    subject=str(m.get("subject") or ""),
                    sender_name=sender_name,
                    sender_email=sender_email,
                    to_addrs=to_addrs,
                    cc_addrs=cc_addrs,
                    body_text=body_text,
                    body_html=body_html,
                    is_read=bool(m.get("isRead", False)),
                    is_starred=((m.get("flag") or {}).get("flagStatus") == "flagged"),
                    attachment_blobs=att_blobs,
                    sent_at=str(m.get("sentDateTime") or m.get("receivedDateTime") or ""),
                    received_at=str(m.get("receivedDateTime") or ""),
                    source="microsoft_graph",
                )
                synced += 1

        self.vault.mark_account_synced(account_id)
        self.vault.record_audit(
            action="sync_microsoft_graph",
            provider="microsoft_graph",
            account_id=account_id,
            dry_run=False,
            status="ok",
            summary=f"Synced {synced} Microsoft 365 Graph messages from {folder}",
        )
        return {"status": "synced", "account_id": account_id, "folder": folder, "synced_messages": synced}

    def send_email(
        self,
        *,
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
    ) -> dict[str, Any]:
        pol = self._policy()
        all_recipients = list(to_addrs) + list(cc_addrs or []) + list(bcc_addrs or [])
        pol.assert_mutation_allowed(
            "send_graph_email",
            provider="microsoft_graph",
            dry_run=dry_run,
            confirm=confirm,
            account_id=account_id,
            recipients=" ".join(all_recipients),
            text=f"{subject}\n{body_text}",
        )
        if not to_addrs:
            raise ValueError("At least one recipient in `to_addrs` is required.")
        draft = self.vault.save_draft(
            account_id=account_id,
            mode="send",
            to_addrs=to_addrs,
            cc_addrs=cc_addrs,
            bcc_addrs=bcc_addrs,
            subject=subject,
            body_text=body_text,
            body_html=body_html,
            attachment_paths=attachment_paths,
            status="preview" if dry_run else "sending",
        )
        if dry_run:
            return {
                "status": "dry_run_preview",
                "requires_confirmation": True,
                "draft": draft,
                "message": "Preview staged. Review details and pass dry_run=False, confirm=True to send via Microsoft Graph.",
            }

        creds = self._load_creds(account_id)
        payload: dict[str, Any] = {
            "message": {
                "subject": subject,
                "body": {
                    "contentType": "HTML" if body_html else "Text",
                    "content": body_html or body_text,
                },
                "toRecipients": [{"emailAddress": {"address": addr}} for addr in to_addrs],
            },
            "saveToSentItems": True,
        }
        if cc_addrs:
            payload["message"]["ccRecipients"] = [{"emailAddress": {"address": addr}} for addr in cc_addrs]
        if bcc_addrs:
            payload["message"]["bccRecipients"] = [{"emailAddress": {"address": addr}} for addr in bcc_addrs]
        if attachment_paths:
            atts = []
            for ap in attachment_paths:
                p = Path(ap).expanduser().resolve()
                if not p.is_file():
                    raise FileNotFoundError(f"Attachment not found: {p}")
                atts.append(
                    {
                        "@odata.type": "#microsoft.graph.fileAttachment",
                        "name": p.name,
                        "contentBytes": base64.b64encode(p.read_bytes()).decode("ascii"),
                    }
                )
            payload["message"]["attachments"] = atts

        with self._client(str(creds["access_token"])) as cli:
            resp = cli.post("/me/sendMail", json=payload)
            resp.raise_for_status()

        self.vault.mark_draft_sent(draft["draft_id"], "graph_sent")
        self.vault.record_audit(
            action="send_graph_email",
            provider="microsoft_graph",
            account_id=account_id,
            dry_run=False,
            status="sent",
            summary=f"Sent Microsoft 365 Graph email to {', '.join(to_addrs)} | {subject}",
        )
        return {"status": "sent", "account_id": account_id, "draft_id": draft["draft_id"]}

    def manage_message_state(
        self,
        *,
        account_id: str,
        message_id: str,
        action: str,
        target_folder: str = "",
        dry_run: bool = True,
        confirm: bool = False,
    ) -> dict[str, Any]:
        msg = self.vault.get_message(message_id)
        if not msg:
            raise LookupError(f"Message {message_id!r} not found.")
        act = action.strip().lower()
        self._policy().assert_mutation_allowed(
            f"graph_{act}",
            provider="microsoft_graph",
            dry_run=dry_run,
            confirm=confirm,
            account_id=account_id,
            folder=target_folder or msg["folder_name"],
            thread_id=msg["thread_id"],
        )
        if dry_run:
            return {
                "status": "dry_run_preview",
                "requires_confirmation": True,
                "account_id": account_id,
                "message_id": message_id,
                "action": act,
                "target_folder": target_folder,
            }

        gid = str(msg.get("graph_id") or "")
        if gid:
            creds = self._load_creds(account_id)
            with self._client(str(creds["access_token"])) as cli:
                if act in ("mark_read", "mark_unread"):
                    r = cli.patch(f"/me/messages/{gid}", json={"isRead": act == "mark_read"})
                    r.raise_for_status()
                elif act in ("star", "unstar"):
                    r = cli.patch(
                        f"/me/messages/{gid}",
                        json={"flag": {"flagStatus": "flagged" if act == "star" else "notFlagged"}},
                    )
                    r.raise_for_status()
                elif act == "move":
                    if not target_folder:
                        raise ValueError("target_folder is required for action='move'.")
                    r = cli.post(f"/me/messages/{gid}/move", json={"destinationId": target_folder})
                    r.raise_for_status()
                else:
                    raise ValueError(f"Unsupported Graph message action: {action!r}")

        updated = self.vault.update_message_flags_local(
            message_id,
            is_read=True if act == "mark_read" else (False if act == "mark_unread" else None),
            is_starred=True if act == "star" else (False if act == "unstar" else None),
            folder_name=target_folder if act == "move" and target_folder else None,
        )
        return {"status": "updated", "action": act, "message": updated}
