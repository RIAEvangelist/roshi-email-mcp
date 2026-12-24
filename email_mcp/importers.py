"""Offline email archive importer for `.eml`, `.mbox`, `.zip`, and `.pst`-extracted folders.

Supports:
  - Individual `.eml` files or recursive folders of `.eml` files (including Maildir / `readpst` / `pffexport` trees)
  - `.mbox` mailbox files (via stdlib `mailbox.mbox`)
  - `.zip` bundles containing `.eml` or `.mbox` files
  - Honest detection of raw binary `.pst` (`!BDN` header) with clear `readpst` / `pffexport` guidance
"""

from __future__ import annotations

import datetime as dt
import email
import email.header
import email.policy
import email.utils
import hashlib
import html as html_mod
import mailbox
import re
import tempfile
import zipfile
from email.message import EmailMessage
from pathlib import Path
from typing import Any

from .vault import EmailVault

_TAG_RE = re.compile(r"<[^>]+>")


def _decode_header_str(val: Any) -> str:
    if val is None:
        return ""
    try:
        parts = email.header.decode_header(str(val))
        out: list[str] = []
        for chunk, enc in parts:
            if isinstance(chunk, bytes):
                out.append(chunk.decode(enc or "utf-8", errors="replace"))
            else:
                out.append(str(chunk))
        return "".join(out).strip()
    except Exception:
        return str(val).strip()


def _parse_addresses(header_val: Any) -> list[str]:
    if not header_val:
        return []
    pairs = email.utils.getaddresses([str(header_val)])
    out: list[str] = []
    for name, addr in pairs:
        name_d = _decode_header_str(name)
        addr_c = addr.strip()
        if addr_c and name_d:
            out.append(f"{name_d} <{addr_c}>")
        elif addr_c:
            out.append(addr_c)
        elif name_d:
            out.append(name_d)
    return out


def _parse_sender(header_val: Any) -> tuple[str, str]:
    pairs = email.utils.getaddresses([str(header_val or "")])
    if not pairs:
        return "", ""
    name, addr = pairs[0]
    return _decode_header_str(name), addr.strip()


def _parse_date_iso(date_val: Any) -> str:
    if not date_val:
        return dt.datetime.now(dt.timezone.utc).isoformat()
    try:
        parsed = email.utils.parsedate_to_datetime(str(date_val))
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=dt.timezone.utc)
        return parsed.astimezone(dt.timezone.utc).isoformat()
    except Exception:
        return str(date_val).strip()


def _html_to_text(raw_html: str) -> str:
    no_script = re.sub(r"(?is)<(script|style)[^>]*>.*?</\1>", " ", raw_html)
    stripped = _TAG_RE.sub(" ", no_script)
    return re.sub(r"\s+", " ", html_mod.unescape(stripped)).strip()


def parse_rfc2822_bytes(
    raw_bytes: bytes,
    *,
    account_id: str,
    provider: str = "local_archive",
    folder_name: str = "Archive",
    uid: str = "",
    flags: list[str] | None = None,
    source: str = "offline_import",
) -> dict[str, Any]:
    """Parse raw RFC 2822 message bytes into a normalized dict ready for `EmailVault.upsert_message`."""
    msg = email.message_from_bytes(raw_bytes, policy=email.policy.default)
    subject = _decode_header_str(msg.get("Subject"))
    sender_name, sender_email = _parse_sender(msg.get("From"))
    to_addrs = _parse_addresses(msg.get("To"))
    cc_addrs = _parse_addresses(msg.get("Cc"))
    bcc_addrs = _parse_addresses(msg.get("Bcc"))
    reply_to = _decode_header_str(msg.get("Reply-To"))
    rfc_id = str(msg.get("Message-ID") or "").strip()
    in_reply_to = str(msg.get("In-Reply-To") or "").strip()
    refs_raw = str(msg.get("References") or "").strip()
    references = [r.strip() for r in refs_raw.split() if r.strip()]
    sent_at = _parse_date_iso(msg.get("Date"))

    body_text = ""
    body_html = ""
    attachment_blobs: list[dict[str, Any]] = []

    if isinstance(msg, EmailMessage) or msg.is_multipart():
        for part in msg.walk():
            if part.is_multipart():
                continue
            ctype = (part.get_content_type() or "application/octet-stream").lower()
            disp = str(part.get_content_disposition() or "").lower()
            fname = _decode_header_str(part.get_filename())
            cid = str(part.get("Content-ID") or "").strip("<> ")
            payload = part.get_payload(decode=True) or b""
            if disp == "attachment" or (fname and ctype not in ("text/plain", "text/html")):
                attachment_blobs.append(
                    {
                        "filename": fname or "attachment.bin",
                        "content_type": ctype,
                        "data": payload,
                        "content_id": cid,
                        "is_inline": disp == "inline",
                    }
                )
            elif ctype == "text/plain" and not body_text:
                charset = part.get_content_charset() or "utf-8"
                body_text = payload.decode(charset, errors="replace")
            elif ctype == "text/html" and not body_html:
                charset = part.get_content_charset() or "utf-8"
                body_html = payload.decode(charset, errors="replace")
    else:
        payload = msg.get_payload(decode=True) or b""
        charset = msg.get_content_charset() or "utf-8"
        text = payload.decode(charset, errors="replace")
        if (msg.get_content_type() or "").lower() == "text/html":
            body_html = text
        else:
            body_text = text

    if not body_text and body_html:
        body_text = _html_to_text(body_html)

    flag_list = list(flags or [])
    is_read = any(f.lower() in ("\\seen", "seen", "read") for f in flag_list)
    is_starred = any(f.lower() in ("\\flagged", "flagged", "starred") for f in flag_list)
    raw_sha = hashlib.sha256(raw_bytes).hexdigest()

    return {
        "account_id": account_id,
        "provider": provider,
        "folder_name": folder_name,
        "rfc_message_id": rfc_id,
        "in_reply_to": in_reply_to,
        "references": references,
        "uid": uid,
        "subject": subject,
        "sender_name": sender_name,
        "sender_email": sender_email,
        "to_addrs": to_addrs,
        "cc_addrs": cc_addrs,
        "bcc_addrs": bcc_addrs,
        "reply_to": reply_to,
        "body_text": body_text,
        "body_html": body_html,
        "flags": flag_list,
        "is_read": is_read,
        "is_starred": is_starred,
        "attachment_blobs": attachment_blobs,
        "sent_at": sent_at,
        "received_at": sent_at,
        "source": source,
        "raw_size_bytes": len(raw_bytes),
        "raw_sha256": raw_sha,
        "raw_headers": {
            "Message-ID": rfc_id,
            "Date": str(msg.get("Date") or ""),
            "X-Folder": _decode_header_str(msg.get("X-Folder")),
        },
    }


def _infer_folder_from_path(root: Path, file_path: Path, default_folder: str = "Archive") -> str:
    try:
        rel = file_path.relative_to(root)
        parts = [p for p in rel.parts[:-1] if p not in (".", "cur", "new", "tmp")]
        if parts:
            return "/".join(parts)
    except ValueError:
        pass
    return default_folder


def import_eml_file(
    vault: EmailVault,
    eml_path: Path,
    *,
    account_id: str,
    folder_name: str = "Archive",
) -> dict[str, Any]:
    raw_bytes = eml_path.read_bytes()
    parsed = parse_rfc2822_bytes(
        raw_bytes,
        account_id=account_id,
        provider="local_archive",
        folder_name=folder_name,
        source="eml_import",
    )
    return vault.upsert_message(**parsed)


def import_mbox_file(
    vault: EmailVault,
    mbox_path: Path,
    *,
    account_id: str,
    folder_name: str | None = None,
) -> int:
    count = 0
    fname = folder_name or mbox_path.stem or "Archive"
    vault.upsert_folder(account_id=account_id, name=fname, full_path=fname, role="archive")
    mbox = mailbox.mbox(str(mbox_path))
    try:
        for msg in mbox:
            raw_bytes = msg.as_bytes()
            parsed = parse_rfc2822_bytes(
                raw_bytes,
                account_id=account_id,
                provider="local_archive",
                folder_name=fname,
                source="mbox_import",
            )
            vault.upsert_message(**parsed)
            count += 1
    finally:
        mbox.close()
    return count


def import_email_archive(
    vault: EmailVault,
    source_path: str | Path,
    *,
    account_id: str = "",
    folder_name: str = "",
) -> dict[str, Any]:
    """Import offline `.eml`, `.mbox`, `.zip`, or `.pst`-extracted directories into `EmailVault`."""
    src = Path(source_path).expanduser().resolve()
    if not src.exists():
        raise FileNotFoundError(f"Archive path does not exist: {src}")

    acct_id = account_id.strip() or f"local_archive:{src.stem.lower()}"
    vault.upsert_account(
        provider="local_archive",
        account_id=acct_id,
        display_name=src.name,
        auth_mode="offline_archive",
        status="imported",
    )

    if src.is_file() and src.suffix.lower() == ".pst":
        header = src.read_bytes()[:4]
        if header == b"!BDN":
            return {
                "status": "pst_extraction_required",
                "account_id": acct_id,
                "source_path": str(src),
                "message": (
                    "Detected raw binary Outlook .pst container (!BDN). Extract it locally first using "
                    "`readpst -e -o ./pst_out <file.pst>` (libpst) or `pffexport` (libpff), then pass the "
                    "extracted directory of .eml / .mbox files to `import_email_archive`."
                ),
            }

    imported_eml = 0
    imported_mbox_msgs = 0
    folders_seen: set[str] = set()

    def _ingest_dir(root_dir: Path) -> None:
        nonlocal imported_eml, imported_mbox_msgs
        for fp in sorted(root_dir.rglob("*")):
            if not fp.is_file():
                continue
            suf = fp.suffix.lower()
            if suf == ".eml":
                fn = folder_name or _infer_folder_from_path(root_dir, fp, "Archive")
                if fn not in folders_seen:
                    vault.upsert_folder(account_id=acct_id, name=fn, full_path=fn, role="archive")
                    folders_seen.add(fn)
                import_eml_file(vault, fp, account_id=acct_id, folder_name=fn)
                imported_eml += 1
            elif suf == ".mbox":
                fn = folder_name or _infer_folder_from_path(root_dir, fp, fp.stem or "Archive")
                imported_mbox_msgs += import_mbox_file(vault, fp, account_id=acct_id, folder_name=fn)
                folders_seen.add(fn)

    if src.is_file():
        suf = src.suffix.lower()
        if suf == ".eml":
            fn = folder_name or "Archive"
            vault.upsert_folder(account_id=acct_id, name=fn, full_path=fn, role="archive")
            folders_seen.add(fn)
            import_eml_file(vault, src, account_id=acct_id, folder_name=fn)
            imported_eml += 1
        elif suf == ".mbox":
            fn = folder_name or src.stem or "Archive"
            imported_mbox_msgs += import_mbox_file(vault, src, account_id=acct_id, folder_name=fn)
            folders_seen.add(fn)
        elif suf == ".zip":
            with tempfile.TemporaryDirectory(prefix="roshi_email_zip_") as tmpdir:
                tmp_root = Path(tmpdir)
                with zipfile.ZipFile(src, "r") as zf:
                    for info in zf.infolist():
                        if info.is_dir():
                            continue
                        target = (tmp_root / info.filename).resolve()
                        if not str(target).startswith(str(tmp_root.resolve())):
                            continue
                        target.parent.mkdir(parents=True, exist_ok=True)
                        target.write_bytes(zf.read(info.filename))
                _ingest_dir(tmp_root)
        else:
            raise ValueError(f"Unsupported archive file extension {suf!r}. Supported: .eml, .mbox, .zip, or extracted .pst directory.")
    else:
        _ingest_dir(src)

    total = imported_eml + imported_mbox_msgs
    vault.mark_account_synced(acct_id)
    vault.record_audit(
        action="import_email_archive",
        provider="local_archive",
        account_id=acct_id,
        dry_run=False,
        status="ok",
        summary=f"Imported {total} messages ({imported_eml} .eml, {imported_mbox_msgs} from .mbox) from {src.name}",
    )
    return {
        "status": "imported",
        "account_id": acct_id,
        "source_path": str(src),
        "totals": {
            "messages_imported": total,
            "eml_files": imported_eml,
            "mbox_messages": imported_mbox_msgs,
            "folders": sorted(folders_seen),
        },
    }
