"""IMAP / SMTP client (SSL, STARTTLS, App Passwords, Custom Domains & Proton Mail Bridge) for Roshi's Email MCP."""

from __future__ import annotations

import base64
import imaplib
import mimetypes
import re
import smtplib
import ssl
from email.message import EmailMessage
from pathlib import Path
from typing import Any

from . import PROVIDER_META
from .config import get_default_config_dir, mask_secret
from .crypto import read_encrypted_json, safe_account_token_path, write_encrypted_json
from .importers import parse_rfc2822_bytes
from .policy import EmailPolicy, load_policy
from .vault import EmailVault

_LIST_RE = re.compile(r'^\((?P<flags>[^)]*)\)\s+(?:"(?P<delim>[^"]*)"|NIL)\s+(?P<name>.+)$')


def _infer_folder_role(name: str, flags: str = "") -> str:
    low_f = flags.lower()
    low_n = name.strip().strip('"').lower()
    if "\\sent" in low_f or low_n in ("sent", "sent items", "sent messages", "sent mail"):
        return "sent"
    if "\\drafts" in low_f or low_n in ("drafts", "draft"):
        return "drafts"
    if "\\trash" in low_f or low_n in ("trash", "deleted", "deleted items", "bin"):
        return "trash"
    if "\\junk" in low_f or low_n in ("spam", "junk", "junk email", "bulk"):
        return "spam"
    if "\\archive" in low_f or low_n in ("archive", "all mail"):
        return "archive"
    if low_n == "inbox":
        return "inbox"
    return "custom"


def _build_ssl_context(*, host: str, allow_localhost_self_signed: bool = False) -> ssl.SSLContext:
    ctx = ssl.create_default_context()
    is_local = (host or "").strip().lower() in ("127.0.0.1", "localhost", "::1")
    if is_local and allow_localhost_self_signed:
        # Proton Mail Bridge serves a self-signed cert strictly on 127.0.0.1
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    return ctx


def _quote_mailbox(name: str) -> str:
    clean = name.strip()
    if clean.startswith('"') and clean.endswith('"'):
        return clean
    if any(ch in clean for ch in (" ", "(", ")", "{", "%", "*")):
        escaped = clean.replace('"', '\\"')
        return f'"{escaped}"'
    return clean


def store_imap_smtp_credentials(
    *,
    account_id: str,
    provider: str,
    email_address: str,
    password: str,
    username: str = "",
    imap_host: str = "",
    imap_port: int = 0,
    imap_security: str = "",
    smtp_host: str = "",
    smtp_port: int = 0,
    smtp_security: str = "",
    display_name: str = "",
    auth_mode: str = "password",
    allow_localhost_self_signed: bool | None = None,
    vault: EmailVault | None = None,
    config_dir: Path | None = None,
) -> dict[str, Any]:
    """Encrypt (DPAPI/PBKDF2) and store IMAP/SMTP credentials strictly outside source repos."""
    prov = provider.strip().lower()
    preset = PROVIDER_META.get(prov, PROVIDER_META["imap_smtp"])
    eff_imap_host = imap_host.strip() or str(preset.get("imap_host") or "")
    eff_imap_port = int(imap_port or preset.get("imap_port") or 993)
    eff_imap_sec = (imap_security.strip() or str(preset.get("imap_security") or "ssl")).lower()
    eff_smtp_host = smtp_host.strip() or str(preset.get("smtp_host") or "")
    eff_smtp_port = int(smtp_port or preset.get("smtp_port") or 465)
    eff_smtp_sec = (smtp_security.strip() or str(preset.get("smtp_security") or "ssl")).lower()
    eff_user = username.strip() or email_address.strip()
    if allow_localhost_self_signed is None:
        allow_localhost_self_signed = prov == "proton_bridge" or eff_imap_host in ("127.0.0.1", "localhost")

    cfg = config_dir or get_default_config_dir()
    if not password.strip():
        raise ValueError("password / app_password / bridge_password cannot be empty.")
    if not eff_imap_host:
        raise ValueError("imap_host is required for this provider.")

    secret_path = safe_account_token_path(account_id, cfg)
    write_encrypted_json(
        secret_path,
        {
            "account_id": account_id,
            "provider": prov,
            "email_address": email_address.strip(),
            "username": eff_user,
            "password": password,
            "auth_mode": auth_mode,
            "imap_host": eff_imap_host,
            "imap_port": eff_imap_port,
            "imap_security": eff_imap_sec,
            "smtp_host": eff_smtp_host,
            "smtp_port": eff_smtp_port,
            "smtp_security": eff_smtp_sec,
            "allow_localhost_self_signed": bool(allow_localhost_self_signed),
        },
        config_dir=cfg,
    )

    v = vault or EmailVault(config_dir=cfg)
    acct = v.upsert_account(
        provider=prov,
        account_id=account_id,
        email_address=email_address.strip(),
        display_name=display_name or email_address.strip(),
        imap_host=eff_imap_host,
        imap_port=eff_imap_port,
        imap_security=eff_imap_sec,
        smtp_host=eff_smtp_host,
        smtp_port=eff_smtp_port,
        smtp_security=eff_smtp_sec,
        auth_mode=auth_mode,
        token_configured=True,
        secret_preview=password,
        status="configured",
        metadata={"allow_localhost_self_signed": bool(allow_localhost_self_signed), "username": eff_user},
    )
    v.record_audit(
        action="store_imap_smtp_credentials",
        provider=prov,
        account_id=account_id,
        dry_run=False,
        status="ok",
        summary=f"Encrypted IMAP/SMTP credentials stored for {email_address or account_id} ({mask_secret(password)})",
    )
    return {"status": "stored", "account": acct, "secret_file": str(secret_path)}


class ImapSmtpClient:
    """Standard-library IMAP/SMTP client supporting SSL, STARTTLS, XOAUTH2, and Proton Bridge."""

    def __init__(self, *, vault: EmailVault | None = None, config_dir: Path | None = None) -> None:
        self.config_dir = config_dir or get_default_config_dir()
        self.vault = vault or EmailVault(config_dir=self.config_dir)

    def _policy(self) -> EmailPolicy:
        return load_policy(self.config_dir)

    def _load_creds(self, account_id: str) -> dict[str, Any]:
        p = safe_account_token_path(account_id, self.config_dir)
        if not p.is_file():
            raise FileNotFoundError(f"No stored encrypted credentials for account {account_id!r}.")
        return read_encrypted_json(p, config_dir=self.config_dir)

    def _connect_imap(self, creds: dict[str, Any]) -> imaplib.IMAP4:
        host = str(creds["imap_host"])
        port = int(creds.get("imap_port") or 993)
        sec = str(creds.get("imap_security") or "ssl").lower()
        allow_self = bool(creds.get("allow_localhost_self_signed", False))
        ctx = _build_ssl_context(host=host, allow_localhost_self_signed=allow_self)
        if sec == "ssl":
            client: imaplib.IMAP4 = imaplib.IMAP4_SSL(host, port, ssl_context=ctx)
        else:
            client = imaplib.IMAP4(host, port)
            if sec == "starttls":
                client.starttls(ssl_context=ctx)
        user = str(creds.get("username") or creds.get("email_address") or "")
        secret = str(creds.get("password") or "")
        if str(creds.get("auth_mode") or "password").lower() == "xoauth2":
            auth_str = f"user={user}\x01auth=Bearer {secret}\x01\x01".encode("utf-8")
            client.authenticate("XOAUTH2", lambda _resp: auth_str)
        else:
            client.login(user, secret)
        return client

    def _connect_smtp(self, creds: dict[str, Any]) -> smtplib.SMTP:
        host = str(creds.get("smtp_host") or "")
        if not host:
            raise ValueError("smtp_host is not configured for this account.")
        port = int(creds.get("smtp_port") or 465)
        sec = str(creds.get("smtp_security") or "ssl").lower()
        allow_self = bool(creds.get("allow_localhost_self_signed", False))
        ctx = _build_ssl_context(host=host, allow_localhost_self_signed=allow_self)
        if sec == "ssl":
            client: smtplib.SMTP = smtplib.SMTP_SSL(host, port, context=ctx, timeout=20)
        else:
            client = smtplib.SMTP(host, port, timeout=20)
            client.ehlo()
            if sec == "starttls":
                client.starttls(context=ctx)
                client.ehlo()
        user = str(creds.get("username") or creds.get("email_address") or "")
        secret = str(creds.get("password") or "")
        if str(creds.get("auth_mode") or "password").lower() == "xoauth2":
            auth_bytes = base64.b64encode(f"user={user}\x01auth=Bearer {secret}\x01\x01".encode("utf-8"))
            client.docmd("AUTH", "XOAUTH2 " + auth_bytes.decode("ascii"))
        else:
            client.login(user, secret)
        return client

    def verify_account(self, account_id: str) -> dict[str, Any]:
        creds = self._load_creds(account_id)
        prov = str(creds.get("provider") or "imap_smtp")
        self._policy().assert_allowed(provider=prov, account_id=account_id)
        imap_ok = False
        smtp_ok = False
        folder_count = 0
        smtp_err = ""
        imap = self._connect_imap(creds)
        try:
            typ, data = imap.list()
            if typ == "OK":
                imap_ok = True
                folder_count = len(data or [])
        finally:
            try:
                imap.logout()
            except Exception:
                pass
        if creds.get("smtp_host"):
            try:
                smtp = self._connect_smtp(creds)
                try:
                    smtp.noop()
                    smtp_ok = True
                finally:
                    try:
                        smtp.quit()
                    except Exception:
                        pass
            except Exception as exc:
                smtp_err = str(exc)

        self.vault.upsert_account(
            provider=prov,
            account_id=account_id,
            status="connected" if imap_ok else "error",
        )
        return {
            "status": "verified" if imap_ok else "failed",
            "account_id": account_id,
            "provider": prov,
            "imap_ok": imap_ok,
            "smtp_ok": smtp_ok,
            "smtp_error": smtp_err,
            "folders_discovered": folder_count,
        }

    def list_folders(self, account_id: str, *, persist: bool = True) -> list[dict[str, Any]]:
        creds = self._load_creds(account_id)
        prov = str(creds.get("provider") or "imap_smtp")
        pol = self._policy()
        pol.assert_allowed(provider=prov, account_id=account_id)
        imap = self._connect_imap(creds)
        folders: list[dict[str, Any]] = []
        try:
            typ, lines = imap.list()
            if typ != "OK" or not lines:
                return []
            for raw_line in lines:
                if not isinstance(raw_line, (bytes, bytearray)):
                    continue
                text = raw_line.decode("utf-8", errors="replace").strip()
                m = _LIST_RE.match(text)
                if not m:
                    continue
                flags = m.group("flags") or ""
                delim = m.group("delim") or "/"
                name = m.group("name").strip().strip('"')
                if pol.is_ignored(account_id=account_id, folder=name):
                    continue
                role = _infer_folder_role(name, flags)
                if persist:
                    rec = self.vault.upsert_folder(
                        account_id=account_id,
                        name=name.split(delim)[-1] if delim and delim in name else name,
                        full_path=name,
                        delimiter=delim,
                        role=role,
                    )
                    folders.append(rec)
                else:
                    folders.append({"account_id": account_id, "name": name, "full_path": name, "role": role})
        finally:
            try:
                imap.logout()
            except Exception:
                pass
        return folders

    def sync_folder(
        self,
        account_id: str,
        *,
        folder: str = "INBOX",
        limit: int = 50,
    ) -> dict[str, Any]:
        creds = self._load_creds(account_id)
        prov = str(creds.get("provider") or "imap_smtp")
        pol = self._policy()
        pol.assert_allowed(provider=prov, account_id=account_id, folder=folder)

        imap = self._connect_imap(creds)
        synced = 0
        deleted_marked = 0
        try:
            typ, _ = imap.select(_quote_mailbox(folder), readonly=True)
            if typ != "OK":
                raise RuntimeError(f"Unable to SELECT IMAP folder {folder!r}.")
            self.vault.upsert_folder(
                account_id=account_id,
                name=folder,
                full_path=folder,
                role=_infer_folder_role(folder),
            )
            typ, uid_data = imap.uid("search", None, "ALL")
            if typ != "OK" or not uid_data:
                return {"status": "synced", "account_id": account_id, "folder": folder, "synced_messages": 0}
            all_uids = [u.decode("ascii", errors="ignore") for u in (uid_data[0] or b"").split() if u]
            target_uids = all_uids[-max(1, int(limit)) :]
            for uid in reversed(target_uids):
                ftyp, fdata = imap.uid("fetch", uid, "(FLAGS RFC822)")
                if ftyp != "OK" or not fdata:
                    continue
                raw_bytes = b""
                flags: list[str] = []
                for item in fdata:
                    if isinstance(item, tuple) and len(item) >= 2:
                        header_info = item[0].decode("utf-8", errors="replace") if isinstance(item[0], bytes) else str(item[0])
                        fm = re.search(r"FLAGS\s*\(([^)]*)\)", header_info, re.IGNORECASE)
                        if fm:
                            flags = [x for x in fm.group(1).split() if x]
                        if isinstance(item[1], (bytes, bytearray)):
                            raw_bytes = bytes(item[1])
                if not raw_bytes:
                    continue
                parsed = parse_rfc2822_bytes(
                    raw_bytes,
                    account_id=account_id,
                    provider=prov,
                    folder_name=folder,
                    uid=uid,
                    flags=flags,
                    source="imap_sync",
                )
                self.vault.upsert_message(**parsed)
                synced += 1
            deleted_marked = self.vault.mark_remote_deletions(
                account_id=account_id,
                folder_name=folder,
                seen_uids=set(all_uids),
            )
        finally:
            try:
                imap.logout()
            except Exception:
                pass

        self.vault.mark_account_synced(account_id)
        self.vault.record_audit(
            action="sync_imap_folder",
            provider=prov,
            account_id=account_id,
            dry_run=False,
            status="ok",
            summary=f"Synced {synced} messages from {folder} (remote deletions marked: {deleted_marked})",
        )
        return {
            "status": "synced",
            "account_id": account_id,
            "provider": prov,
            "folder": folder,
            "synced_messages": synced,
            "remote_deletions_marked": deleted_marked,
        }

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
        in_reply_to: str = "",
        references: list[str] | None = None,
        dry_run: bool = True,
        confirm: bool = False,
    ) -> dict[str, Any]:
        acct = self.vault.get_account(account_id)
        prov = (acct or {}).get("provider", "imap_smtp")
        recips_str = " ".join(list(to_addrs) + list(cc_addrs or []) + list(bcc_addrs or []))
        pol = self._policy()
        pol.assert_mutation_allowed(
            "send_email",
            provider=prov,
            dry_run=dry_run,
            confirm=confirm,
            account_id=account_id,
            recipients=recips_str,
            text=f"{subject}\n{body_text}",
        )
        if not to_addrs:
            raise ValueError("At least one recipient in `to_addrs` is required.")

        draft = self.vault.save_draft(
            account_id=account_id,
            mode="reply" if in_reply_to else "send",
            to_addrs=to_addrs,
            cc_addrs=cc_addrs,
            bcc_addrs=bcc_addrs,
            subject=subject,
            body_text=body_text,
            body_html=body_html,
            attachment_paths=attachment_paths,
            reply_to_message_id=in_reply_to,
            status="preview" if dry_run else "sending",
        )
        if dry_run:
            self.vault.record_audit(
                action="send_email_preview",
                provider=prov,
                account_id=account_id,
                dry_run=True,
                status="preview",
                summary=f"Dry-run preview to {', '.join(to_addrs)} | {subject}",
            )
            return {
                "status": "dry_run_preview",
                "requires_confirmation": True,
                "draft": draft,
                "message": "Preview staged. Review recipients, subject, attachments, and body, then call again with dry_run=False, confirm=True.",
            }

        creds = self._load_creds(account_id)
        from_addr = str(creds.get("email_address") or creds.get("username") or "")
        msg = EmailMessage()
        msg["From"] = from_addr
        msg["To"] = ", ".join(to_addrs)
        if cc_addrs:
            msg["Cc"] = ", ".join(cc_addrs)
        msg["Subject"] = subject
        if in_reply_to:
            msg["In-Reply-To"] = in_reply_to
        if references:
            msg["References"] = " ".join(references)
        msg.set_content(body_text or "")
        if body_html:
            msg.add_alternative(body_html, subtype="html")
        for ap in (attachment_paths or []):
            p = Path(ap).expanduser().resolve()
            if not p.is_file():
                raise FileNotFoundError(f"Attachment not found: {p}")
            ctype, _ = mimetypes.guess_type(str(p))
            maintype, subtype = (ctype or "application/octet-stream").split("/", 1)
            msg.add_attachment(p.read_bytes(), maintype=maintype, subtype=subtype, filename=p.name)

        all_rcpts = list(to_addrs) + list(cc_addrs or []) + list(bcc_addrs or [])
        smtp = self._connect_smtp(creds)
        try:
            smtp.send_message(msg, from_addr=from_addr, to_addrs=all_rcpts)
        finally:
            try:
                smtp.quit()
            except Exception:
                pass

        ext_id = str(msg.get("Message-ID") or draft["draft_id"])
        self.vault.mark_draft_sent(draft["draft_id"], ext_id)
        self.vault.record_audit(
            action="send_email",
            provider=prov,
            account_id=account_id,
            dry_run=False,
            status="sent",
            summary=f"Sent email to {', '.join(to_addrs)} | {subject}",
        )
        return {"status": "sent", "account_id": account_id, "draft_id": draft["draft_id"], "message_id": ext_id}

    def manage_message_flags(
        self,
        *,
        account_id: str,
        message_id: str,
        action: str,
        target_folder: str = "",
        dry_run: bool = True,
        confirm: bool = False,
    ) -> dict[str, Any]:
        """Mark read/unread, star/unstar, or move an IMAP message (dry-run gated)."""
        msg = self.vault.get_message(message_id)
        if not msg:
            raise LookupError(f"Message {message_id!r} not found in vault.")
        act = action.strip().lower()
        pol = self._policy()
        pol.assert_mutation_allowed(
            f"imap_{act}",
            provider=msg["provider"],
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

        uid = str(msg.get("uid") or "").strip()
        if uid and msg["provider"] != "local_archive":
            creds = self._load_creds(account_id)
            imap = self._connect_imap(creds)
            try:
                imap.select(_quote_mailbox(msg["folder_name"]), readonly=False)
                if act == "mark_read":
                    imap.uid("store", uid, "+FLAGS", "(\\Seen)")
                elif act == "mark_unread":
                    imap.uid("store", uid, "-FLAGS", "(\\Seen)")
                elif act == "star":
                    imap.uid("store", uid, "+FLAGS", "(\\Flagged)")
                elif act == "unstar":
                    imap.uid("store", uid, "-FLAGS", "(\\Flagged)")
                elif act == "move":
                    if not target_folder:
                        raise ValueError("target_folder is required for action='move'.")
                    typ, _ = imap.uid("copy", uid, _quote_mailbox(target_folder))
                    if typ == "OK":
                        imap.uid("store", uid, "+FLAGS", "(\\Deleted)")
                        imap.expunge()
                else:
                    raise ValueError(f"Unsupported flag action: {action!r}")
            finally:
                try:
                    imap.logout()
                except Exception:
                    pass

        updated = self.vault.update_message_flags_local(
            message_id,
            is_read=True if act == "mark_read" else (False if act == "mark_unread" else None),
            is_starred=True if act == "star" else (False if act == "unstar" else None),
            folder_name=target_folder if act == "move" and target_folder else None,
        )
        self.vault.record_audit(
            action=f"message_{act}",
            provider=msg["provider"],
            account_id=account_id,
            dry_run=False,
            status="ok",
            summary=f"{act} on {message_id}",
        )
        return {"status": "updated", "action": act, "message": updated}
